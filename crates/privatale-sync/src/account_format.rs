// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

//! Authenticate the owner-wide floor before considering a CAS. After a lost
//! race, authenticate the winner before deciding whether another write is needed.
use crate::{
    Result,
    keyring::{self, Ring},
    sync_v1::{
        client::{Client, Exchange, SyncError},
        wire::{FormatRecord, b64_decode, b64_encode},
    },
};
use privatale_core::format_v1;

#[derive(Debug)]
pub enum Error {
    Transport(SyncError),
    Invalid,
}
impl From<SyncError> for Error {
    fn from(e: SyncError) -> Self {
        Self::Transport(e)
    }
}

#[cfg(target_os = "linux")]
pub fn reconcile<E: Exchange>(
    client: &mut Client<E>,
    owner: &[u8; 16],
    root: &[u8; 32],
    ring: &mut Ring,
    remembered: u32,
    publish: u32,
) -> std::result::Result<u32, Error> {
    reconcile_with_nonce(client, owner, root, ring, remembered, publish, || {
        crate::random().map_err(|_| Error::Invalid)
    })
}
pub fn reconcile_with_nonce<E: Exchange>(
    client: &mut Client<E>,
    owner: &[u8; 16],
    root: &[u8; 32],
    ring: &mut Ring,
    remembered: u32,
    publish: u32,
    mut nonce: impl FnMut() -> std::result::Result<[u8; 24], Error>,
) -> std::result::Result<u32, Error> {
    for _ in 0..8 {
        let state = client.account_format()?;
        let record_version = state.record.as_ref().map(|r| r.key_version);
        let remote = if let Some(record) = state.record {
            if ring.get(root, record.key_version).is_none() {
                keyring::fetch(ring, root, client, *owner).map_err(|error| match error {
                    keyring::KeyError::Sync(transport) => Error::Transport(transport),
                    _ => Error::Invalid,
                })?;
            }
            let key = ring.get(root, record.key_version).ok_or(Error::Invalid)?;
            let bytes = b64_decode(&record.ciphertext).map_err(|_| Error::Invalid)?;
            format_v1::open(key, owner, record.key_version, &bytes).map_err(|_| Error::Invalid)?
        } else {
            0
        };
        let older_key = record_version.is_some_and(|version| version < ring.max());
        if remote < remembered || (older_key && remote > remembered) {
            return Err(Error::Invalid);
        }
        if remote > format_v1::SUPPORTED || (remote >= publish && !older_key) {
            return Ok(remote);
        }
        let (key, version) = ring.current(root);
        let publish = publish.max(remote);
        let nonce = nonce()?;
        if nonce == [0; 24] {
            return Err(Error::Invalid);
        }
        let bytes =
            format_v1::seal(key, owner, version, publish, &nonce).map_err(|_| Error::Invalid)?;
        let record = FormatRecord {
            key_version: version,
            ciphertext: b64_encode(&bytes),
        };
        match client.compare_set_format(state.revision, record) {
            Ok(()) => return Ok(publish),
            Err(SyncError::Conflict) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::Transport(SyncError::Conflict))
}
pub fn writable(minimum: u32) -> Result<()> {
    if minimum > format_v1::SUPPORTED {
        Err("E_FORMAT_OUTDATED")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_v1::client::Shared;
    use std::sync::{Arc, Barrier};
    use zeroize::Zeroizing;

    struct ConcurrentReader {
        shared: Shared,
        first: Option<Arc<Barrier>>,
    }
    impl Exchange for ConcurrentReader {
        fn send(
            &mut self,
            method: &str,
            path: &str,
            token: &str,
            body: Option<&[u8]>,
        ) -> std::result::Result<(u16, Vec<u8>), SyncError> {
            let response = self.shared.send(method, path, token, body)?;
            if method == "GET"
                && let Some(barrier) = self.first.take()
            {
                barrier.wait();
            }
            Ok(response)
        }
    }
    #[test]
    fn rotation_reseals_the_known_floor_and_rejects_an_old_key_raise() {
        let shared = Shared::new();
        let owner = [3; 16];
        let root = [8; 32];
        shared.0.lock().unwrap().issue_session(owner, "reader");
        let mut client = Client::new(shared, Zeroizing::new("reader".into()), [4; 16], owner);
        let mut ring = Ring::default();
        reconcile(&mut client, &owner, &root, &mut ring, 0, 2).unwrap();
        ring.insert(2, &[9; 32]);
        assert_eq!(
            reconcile(&mut client, &owner, &root, &mut ring, 2, 0).unwrap(),
            2
        );
        let state = client.account_format().unwrap();
        assert_eq!(state.record.unwrap().key_version, 2);
        let forged = format_v1::seal(&root, &owner, 1, 3, &[7; 24]).unwrap();
        client
            .compare_set_format(
                state.revision,
                FormatRecord {
                    key_version: 1,
                    ciphertext: b64_encode(&forged),
                },
            )
            .unwrap();
        assert!(matches!(
            reconcile(&mut client, &owner, &root, &mut ring, 2, 0),
            Err(Error::Invalid)
        ));
    }
    #[test]
    fn raised_floor_between_observation_and_publication_blocks_older_writer() {
        let shared = Shared::new();
        let owner = [3; 16];
        let root = [8; 32];
        shared.0.lock().unwrap().issue_session(owner, "reader");
        let mut client = Client::new(shared, Zeroizing::new("reader".into()), [4; 16], owner);
        let mut ring = Ring::default();
        assert_eq!(
            reconcile(&mut client, &owner, &root, &mut ring, 0, 0).unwrap(),
            0
        );
        let future = format_v1::SUPPORTED + 1;
        reconcile(&mut client, &owner, &root, &mut ring, 0, future).unwrap();
        let revision = client.account_format().unwrap().revision;
        let newly_seen = reconcile(
            &mut client,
            &owner,
            &root,
            &mut ring,
            0,
            format_v1::SUPPORTED,
        )
        .unwrap();
        assert_eq!(writable(newly_seen), Err("E_FORMAT_OUTDATED"));
        ring.insert(2, &[9; 32]);
        let observed = reconcile(
            &mut client,
            &owner,
            &root,
            &mut ring,
            future,
            format_v1::SUPPORTED,
        )
        .unwrap();
        assert_eq!(writable(observed), Err("E_FORMAT_OUTDATED"));
        assert_eq!(client.account_format().unwrap().revision, revision);
    }
    #[test]
    fn simultaneous_publishers_keep_the_higher_authenticated_floor() {
        let shared = Shared::new();
        let owner = [3; 16];
        let barrier = Arc::new(Barrier::new(2));
        let handles = [1, 2].map(|minimum| {
            let token = format!("session-{minimum}");
            shared.0.lock().unwrap().issue_session(owner, &token);
            let transport = ConcurrentReader {
                shared: shared.clone(),
                first: Some(barrier.clone()),
            };
            std::thread::spawn(move || {
                let mut client =
                    Client::new(transport, Zeroizing::new(token), [minimum as u8; 16], owner);
                reconcile(
                    &mut client,
                    &owner,
                    &[8; 32],
                    &mut Ring::default(),
                    0,
                    minimum,
                )
                .unwrap()
            })
        });
        for handle in handles {
            handle.join().unwrap();
        }
        let token = "reader".to_owned();
        shared.0.lock().unwrap().issue_session(owner, &token);
        let mut client = Client::new(shared, Zeroizing::new(token), [4; 16], owner);
        assert_eq!(
            reconcile(&mut client, &owner, &[8; 32], &mut Ring::default(), 0, 0).unwrap(),
            2
        );
    }
}
