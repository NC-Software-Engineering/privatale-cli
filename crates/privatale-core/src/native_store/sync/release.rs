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
//! Durable module release fence across the encrypted state and its mailbox.
use super::*;
use hkdf::hmac::{Hmac, KeyInit, Mac};

// Preserve the prior layout in the encrypted version field. Older agents
// already reject these versions, including on previously opened writers.
const RELEASE_BASE: i64 = 0x525300;
pub(in crate::native_store) fn release_layout(version: i64) -> Option<i64> {
    let layout = version.checked_sub(RELEASE_BASE)?;
    known_schema(layout).then_some(layout)
}

fn position(
    tx: &Connection,
    stream: [u8; 16],
    owner: [u8; 16],
) -> Result<Option<(u64, u64)>, Error> {
    if stream == owner || !has_table(tx, "main", "sync_disabled")? {
        return Ok(None);
    }
    let eligible: bool = tx
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_disabled)
             AND NOT EXISTS(SELECT 1 FROM mailbox.outbox)
             AND NOT EXISTS(SELECT 1 FROM sync_pending)
             AND NOT EXISTS(SELECT 1 FROM mailbox.snapshot_inflight)
             AND NOT EXISTS(SELECT 1 FROM sync_forget)
             AND NOT EXISTS(SELECT 1 FROM mailbox.inbox)
             AND NOT EXISTS(SELECT 1 FROM mailbox.waiting)
             AND NOT EXISTS(SELECT 1 FROM sync_checkpoint_pending)
             AND NOT EXISTS(SELECT 1 FROM sync_notices)
             AND EXISTS(SELECT 1 FROM sync_control WHERE id=1 AND suspect IS NULL)",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::Database)?;
    if !eligible {
        return Ok(None);
    }
    let pushed = number(
        tx.query_row("SELECT ack_seq FROM sync_control WHERE id=1", [], |r| {
            r.get(0)
        })
        .map_err(|_| Error::Database)?,
    )?;
    Ok(Some((cursor(tx)?, pushed)))
}

fn tag(
    key: &[u8; 32],
    id: &Identity,
    stream: [u8; 16],
    position: (u64, u64),
    files: [u8; 32],
) -> Hmac<Sha256> {
    let key = crate::amk_v1::hkdf_key(key, None, b"privatale/module-release/v1");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[..]).expect("32-byte HMAC key");
    for field in [
        &id.owner[..],
        &id.device,
        &id.pair_id,
        &id.marker,
        &id.peer.to_be_bytes(),
        &stream,
        &position.0.to_be_bytes(),
        &position.1.to_be_bytes(),
        &files,
    ] {
        mac.update(field);
    }
    mac
}

fn layouts(tx: &Connection, version: i64) -> Result<(), Error> {
    for schema in ["main", "mailbox"] {
        tx.execute_batch(&format!("PRAGMA {schema}.user_version={version}"))
            .map_err(|_| Error::Database)?;
    }
    Ok(())
}

impl SyncStore {
    /// Local-only group selection reports unsent work before opening the network client.
    pub fn has_outgoing(&self) -> Result<bool, Error> {
        self.store
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM mailbox.outbox)", [], |row| {
                row.get(0)
            })
            .map_err(|_| Error::Database)
    }

    pub fn release_position(
        &mut self,
        media_settled: impl FnOnce() -> Result<bool, Error>,
    ) -> Result<Option<(u64, u64)>, Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let pos = position(&tx, self.stream, self.store.owner)?;
        Ok(if pos.is_some() && media_settled()? {
            pos
        } else {
            None
        })
    }

    pub fn mark_releasing(
        &mut self,
        key: &[u8; 32],
        expected: (u64, u64),
        files: [u8; 32],
        media_matches: impl FnOnce() -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if position(&tx, self.stream, self.store.owner)? != Some(expected) || !media_matches()? {
            return Ok(false);
        }
        let mac = tag(key, &identity(&tx)?, self.stream, expected, files)
            .finalize()
            .into_bytes();
        let layout = schema_version(&tx, "main")?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS mailbox.module_release(id INTEGER PRIMARY KEY CHECK(id=1),cursor BLOB NOT NULL,pushed BLOB NOT NULL,mac BLOB NOT NULL)").map_err(|_|Error::Database)?;
        tx.execute(
            "INSERT OR REPLACE INTO mailbox.module_release VALUES(1,?1,?2,?3)",
            params![
                expected.0.to_be_bytes().as_slice(),
                expected.1.to_be_bytes().as_slice(),
                mac.as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
        layouts(&tx, RELEASE_BASE + layout)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(true)
    }
}

/// Verified local marker. Only recovery of a fenced module constructs this proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRelease {
    owner: [u8; 16],
    device: [u8; 16],
    stream: [u8; 16],
    cursor: u64,
    pushed_seq: u64,
    files_hash: [u8; 32],
    pair: [u8; 16],
    marker_mac: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub struct ReleaseReceipt {
    pub proof: VerifiedRelease,
    pub recorded_ms: u64,
    pub remaining_manifest: Option<Vec<u8>>,
}

impl SyncStore {
    pub fn release_receipt(&self, stream: [u8; 16]) -> Result<Option<ReleaseReceipt>, Error> {
        let db = &self.store.db;
        if !has_table(db, "main", "module_receipts")? {
            return Ok(None);
        }
        let receipt = db.query_row(
            "SELECT cursor,pushed,mac,recorded_ms,manifest,device,files_hash,pair FROM module_receipts WHERE stream=?1",
            [stream.as_slice()],
            |r| {
                Ok(ReleaseReceipt {
                    proof: VerifiedRelease {
                        owner: self.store.owner,
                        device: r.get(5)?,
                        pair: r.get(7)?,
                        files_hash: r.get(6)?,
                        stream,
                        cursor: u64::from_be_bytes(r.get(0)?),
                        pushed_seq: u64::from_be_bytes(r.get(1)?),
                        marker_mac: r.get(2)?,
                    },
                    recorded_ms: u64::from_be_bytes(r.get(3)?),
                    remaining_manifest: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|_| Error::Database)?;
        if receipt.as_ref().is_some_and(|r| {
            r.remaining_manifest.is_some() && r.proof.device != self.store.replica.device_id
        }) {
            return Err(Error::WrongOwner);
        }
        Ok(receipt)
    }

    pub fn record_release(
        &mut self,
        proof: &VerifiedRelease,
        now_ms: u64,
        manifest: &[u8],
    ) -> Result<(), Error> {
        if self.stream != self.store.owner
            || proof.owner != self.stream
            || proof.stream == self.stream
            || proof.device != self.store.replica.device_id
        {
            return Err(Error::WrongOwner);
        }
        if crate::sha256(manifest) != proof.files_hash {
            return Err(Error::InvalidIdentity);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS module_receipts(
          stream BLOB PRIMARY KEY, cursor BLOB NOT NULL, pushed BLOB NOT NULL,
          mac BLOB NOT NULL, recorded_ms BLOB NOT NULL, manifest BLOB, device BLOB NOT NULL, files_hash BLOB NOT NULL, pair BLOB NOT NULL
        ) WITHOUT ROWID").map_err(|_|Error::Database)?;
        tx.execute(
            "INSERT INTO module_receipts VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                proof.stream.as_slice(),
                proof.cursor.to_be_bytes().as_slice(),
                proof.pushed_seq.to_be_bytes().as_slice(),
                proof.marker_mac.as_slice(),
                now_ms.to_be_bytes().as_slice(),
                manifest,
                proof.device.as_slice(),
                proof.files_hash.as_slice(),
                proof.pair.as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }

    /// Bind a fully downloaded replacement to the exact release that authorized it.
    pub fn seal_rebuild(&mut self, proof: &VerifiedRelease) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let id = identity(&tx)?;
        if self.stream != proof.stream
            || id.owner != proof.owner
            || id.device != proof.device
            || id.pair_id == proof.pair
            || cursor(&tx)? < proof.cursor
        {
            return Err(Error::InvalidIdentity);
        }
        tx.execute_batch(
            "CREATE TABLE module_rebuild(id INTEGER PRIMARY KEY CHECK(id=1), mac BLOB NOT NULL)",
        )
        .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT INTO module_rebuild VALUES(1,?1)",
            [proof.marker_mac.as_slice()],
        )
        .map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)
    }

    /// The main receipt remains the write barrier until the replacement is durable.
    pub fn activate_rebuild(
        &mut self,
        proof: &VerifiedRelease,
        replacement: &Store,
    ) -> Result<(), Error> {
        let db = &replacement.db;
        let id = identity(db)?;
        if self.stream != self.store.owner
            || self.store.owner != proof.owner
            || self.store.replica.device_id != proof.device
            || id.owner != proof.owner
            || id.device != proof.device
            || id.pair_id == proof.pair
            || !has_table(db, "main", "module_rebuild")?
        {
            return Err(Error::InvalidIdentity);
        }
        let valid: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM module_rebuild, module_binding
                               WHERE mac=?1 AND stream=?2)",
                params![proof.marker_mac.as_slice(), proof.stream.as_slice()],
                |row| row.get(0),
            )
            .map_err(|_| Error::Database)?;
        if !valid {
            return Err(Error::InvalidIdentity);
        }
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        let deleted = tx.execute(
            "DELETE FROM module_receipts WHERE stream=?1 AND device=?2 AND mac=?3 AND manifest IS NULL",
            params![proof.stream.as_slice(), proof.device.as_slice(), proof.marker_mac.as_slice()],
        ).map_err(|_| Error::Database)?;
        if deleted != 1 {
            return Err(Error::InvalidIdentity);
        }
        tx.commit().map_err(|_| Error::Database)
    }

    pub fn finish_release_cleanup(&mut self, proof: &VerifiedRelease) -> Result<(), Error> {
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if tx
            .execute(
                "UPDATE module_receipts SET manifest=NULL WHERE stream=?1 AND mac=?2",
                params![proof.stream.as_slice(), proof.marker_mac.as_slice()],
            )
            .map_err(|_| Error::Database)?
            != 1
        {
            return Err(Error::InvalidIdentity);
        }
        tx.commit().map_err(|_| Error::Database)
    }
}

/// Only a directory already detached from the live module can be partially empty.
/// Match surviving databases to the encrypted receipt before unlinking them.
impl VerifiedRelease {
    pub fn matches_stream(&self, owner: [u8; 16], device: [u8; 16], stream: [u8; 16]) -> bool {
        self.owner == owner && self.device == device && self.stream == stream && stream != owner
    }
    pub fn marker_mac(&self) -> &[u8; 32] {
        &self.marker_mac
    }
    pub fn progress(&self) -> (u64, u64) {
        (self.cursor, self.pushed_seq)
    }
    pub fn verify_cleanup_files(&self, dir: &Path, key: &[u8; 32]) -> Result<(), Error> {
        let state = dir.join("state.db").try_exists().map_err(|_| Error::Io)?;
        let mailbox = dir.join("mailbox.db");
        if !mailbox.try_exists().map_err(|_| Error::Io)? {
            return if !state && !dir.join("media").try_exists().map_err(|_| Error::Io)? {
                Ok(())
            } else {
                Err(Error::WrongMailbox)
            };
        }
        let db = Connection::open_with_flags(
            &mailbox,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Database)?;
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        if release_layout(version).is_none() {
            return Err(Error::WrongMailbox);
        }
        let matches: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM module_release m,identity i
               WHERE i.id=1 AND m.id=1 AND i.pair_id=?1 AND i.owner=?2
               AND m.mac=?3 AND m.cursor=?4 AND m.pushed=?5)
             AND NOT EXISTS(SELECT 1 FROM outbox)
             AND NOT EXISTS(SELECT 1 FROM inbox)
             AND NOT EXISTS(SELECT 1 FROM snapshot_inflight)
             AND NOT EXISTS(SELECT 1 FROM waiting)",
                params![
                    self.pair.as_slice(),
                    self.owner.as_slice(),
                    self.marker_mac.as_slice(),
                    self.cursor.to_be_bytes().as_slice(),
                    self.pushed_seq.to_be_bytes().as_slice()
                ],
                |row| row.get(0),
            )
            .map_err(|_| Error::WrongMailbox)?;
        if !matches {
            return Err(Error::WrongMailbox);
        }
        if state {
            let mut db = keyed(dir, key)?;
            attach(&db, dir)?;
            let tx = db
                .transaction_with_behavior(TransactionBehavior::Exclusive)
                .map_err(|_| Error::Database)?;
            let state_version: i64 = tx
                .query_row("PRAGMA main.user_version", [], |r| r.get(0))
                .map_err(|_| Error::Database)?;
            if state_version != version {
                return Err(Error::WrongMailbox);
            }
            // Restore the original layout only inside this transaction so the
            // regular identity and pending-work checks can read fenced state.
            layouts(&tx, release_layout(version).ok_or(Error::InvalidSchema)?)?;
            let id = identity(&tx)?;
            let pos = self.progress();
            if id.pair_id != self.pair
                || id.device != self.device
                || id.owner != self.owner
                || position(&tx, self.stream, self.owner)? != Some(pos)
                || tag(key, &id, self.stream, pos, self.files_hash)
                    .verify_slice(&self.marker_mac)
                    .is_err()
            {
                return Err(Error::InvalidIdentity);
            }
            tx.rollback().map_err(|_| Error::Database)?;
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseRecovery {
    Unmarked,
    Confirmed(VerifiedRelease),
    Cancelled,
}

/// Inspect the encrypted layout before consulting the untrusted mailbox.
/// Temporarily restoring both versions under the exclusive lock lets us use
/// the usual identity and queue checks. A verified fence rolls this back.
pub fn recover_module_release(
    dir: &Path,
    key: &[u8; 32],
    owner: [u8; 16],
    device: [u8; 16],
    marker: [u8; 32],
    stream: [u8; 16],
    files: impl FnOnce() -> Result<Option<[u8; 32]>, Error>,
) -> Result<ReleaseRecovery, Error> {
    let mut db = keyed(dir, key)?;
    let version = |db: &Connection, schema: &str| {
        db.query_row(&format!("PRAGMA {schema}.user_version"), [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(|_| Error::Database)
    };
    if release_layout(version(&db, "main")?).is_none() {
        return Ok(ReleaseRecovery::Unmarked);
    }
    attach(&db, dir)?;
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(|_| Error::Database)?;
    let current = version(&tx, "main")?;
    let Some(layout) = release_layout(current) else {
        return Ok(ReleaseRecovery::Unmarked);
    };
    if version(&tx, "mailbox")? != current {
        return Err(Error::WrongMailbox);
    }
    layouts(&tx, layout)?;
    let id = identity(&tx)?;
    if id.owner != owner || id.device != device || id.marker != marker || stream == owner {
        return Err(Error::InvalidIdentity);
    }
    check_mailbox(&tx, "mailbox", owner)?;
    check_pair(&tx, id.pair_id)?;
    let bound: [u8; 16] = tx
        .query_row(
            "SELECT stream FROM module_binding WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .map_err(|_| Error::InvalidSchema)?;
    if bound != stream {
        return Err(Error::WrongOwner);
    }

    let has_marker = has_table(&tx, "mailbox", "module_release")?;
    if has_marker
        && let Some(pos) = position(&tx, stream, owner)?
        && let Some(files) = files()?
    {
        let valid = tx
            .query_row(
                "SELECT cursor,pushed,mac FROM mailbox.module_release WHERE id=1",
                [],
                |r| {
                    use rusqlite::types::ValueRef;
                    let (ValueRef::Blob(c), ValueRef::Blob(p), ValueRef::Blob(mac)) =
                        (r.get_ref(0)?, r.get_ref(1)?, r.get_ref(2)?)
                    else {
                        return Ok(false);
                    };
                    Ok(c == pos.0.to_be_bytes()
                        && p == pos.1.to_be_bytes()
                        && tag(key, &id, stream, pos, files).verify_slice(mac).is_ok())
                },
            )
            .optional()
            .map_err(|_| Error::Database)?
            .unwrap_or(false);
        if valid {
            tx.rollback().map_err(|_| Error::Database)?;
            let marker_mac = tag(key, &id, stream, pos, files)
                .finalize()
                .into_bytes()
                .into();
            return Ok(ReleaseRecovery::Confirmed(VerifiedRelease {
                owner,
                device,
                stream,
                pair: id.pair_id,
                files_hash: files,
                cursor: pos.0,
                pushed_seq: pos.1,
                marker_mac,
            }));
        }
    }
    if has_marker {
        tx.execute("DELETE FROM mailbox.module_release", [])
            .map_err(|_| Error::Database)?;
    }
    tx.commit().map_err(|_| Error::Database)?;
    Ok(ReleaseRecovery::Cancelled)
}
