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

//! `/sync/v1` wire contract, typed client, in-memory reference server and the
//! public conformance scenarios (`docs/protocol/sync-v1.md`).
pub mod client;
#[cfg(target_os = "linux")]
pub mod conformance;
#[cfg(target_os = "linux")]
pub mod http;
#[cfg(any(target_os = "linux", feature = "reference-server"))]
pub mod server;
pub mod wire;

#[cfg(target_os = "linux")]
pub use harness::MemoryHarness;
#[cfg(target_os = "linux")]
mod harness {
    use super::*;
    use zeroize::Zeroizing;

    /// Conformance harness over the in-memory reference server.
    pub struct MemoryHarness {
        pub server: client::Shared,
        sessions: u64,
    }

    impl MemoryHarness {
        pub fn new() -> Self {
            Self {
                server: client::Shared::new(),
                sessions: 0,
            }
        }
    }

    impl Default for MemoryHarness {
        fn default() -> Self {
            Self::new()
        }
    }

    impl conformance::Harness for MemoryHarness {
        type Ex = client::Shared;
        fn session(&mut self, owner: u8) -> (client::Shared, Zeroizing<String>) {
            self.sessions += 1;
            let token = format!(
                "synthetic-{owner}-{}-{}",
                self.sessions,
                crate::hex(&crate::random::<16>().expect("entropy"))
            );
            self.server
                .0
                .lock()
                .expect("server")
                .issue_session(conformance::owner_bytes(owner), &token);
            (self.server.clone(), Zeroizing::new(token))
        }
        fn advance_days(&mut self, days: u64) {
            self.server
                .0
                .lock()
                .expect("server")
                .advance(days * server::DAY);
        }
        fn set_quota(&mut self, owner: u8, bytes: u64) {
            assert!(
                self.server
                    .0
                    .lock()
                    .expect("server")
                    .set_quota(conformance::owner_bytes(owner), bytes)
            );
        }
        fn set_media_quota(&mut self, owner: u8, bytes: u64) {
            self.server
                .0
                .lock()
                .expect("server")
                .set_media_quota(conformance::owner_bytes(owner), bytes);
        }
        fn crash_after_next_snapshot_write(&mut self) -> bool {
            self.server
                .0
                .lock()
                .expect("server")
                .crash_after_next_snapshot_write();
            true
        }
    }
}
