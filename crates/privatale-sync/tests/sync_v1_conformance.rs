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
#![cfg(target_os = "linux")]
//! Runs every public `/sync/v1` conformance scenario against the in-memory
//! reference server. A real server runs the same scenarios through the
//! `sync-v1-conformance` example.
use privatale_sync::sync_v1::{
    MemoryHarness,
    client::{Exchange, Shared, SyncError},
    conformance::{Harness, run_all},
};

#[test]
fn reference_server_passes_every_scenario() {
    let results = run_all(&mut MemoryHarness::new());
    let failed: Vec<_> = results.iter().filter(|(_, r)| r.is_err()).collect();
    for (name, r) in &results {
        eprintln!(
            "{name}: {}",
            r.as_ref()
                .map_or_else(|e| format!("FAIL {e}"), |_| "PASS".into())
        );
    }
    assert!(
        failed.is_empty(),
        "{} of {} scenarios failed",
        failed.len(),
        results.len()
    );
    assert_eq!(results.len(), 41);
}

/// A server may expire an access token after minutes, and a slow store makes
/// a long scenario outlive it. Here every token is refused (`401`) after
/// `ACCESS_REQUESTS` requests, so a scenario that leans on one token for too
/// many sequential requests fails instead of passing only on a fast server.
const ACCESS_REQUESTS: usize = 64;

struct ShortLived {
    inner: MemoryHarness,
    used: Spent,
}

type Spent = std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, usize>>>;

#[derive(Clone)]
struct ShortLivedExchange {
    inner: Shared,
    used: Spent,
}

impl Exchange for ShortLivedExchange {
    fn send(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        let n = {
            let mut used = self.used.lock().expect("budget");
            let n = used.entry(bearer.to_string()).or_insert(0);
            *n += 1;
            *n
        };
        if n > ACCESS_REQUESTS {
            return Ok((401, br#"{"error":"unauthenticated"}"#.to_vec()));
        }
        self.inner.send(method, target, bearer, body)
    }
}

impl Harness for ShortLived {
    type Ex = ShortLivedExchange;
    fn session(&mut self, owner: u8) -> (ShortLivedExchange, zeroize::Zeroizing<String>) {
        let (inner, token) = self.inner.session(owner);
        (
            ShortLivedExchange {
                inner,
                used: self.used.clone(),
            },
            token,
        )
    }
    fn advance_days(&mut self, days: u64) {
        self.inner.advance_days(days);
    }
    fn set_quota(&mut self, owner: u8, bytes: u64) {
        self.inner.set_quota(owner, bytes);
    }
    fn set_media_quota(&mut self, owner: u8, bytes: u64) {
        self.inner.set_media_quota(owner, bytes);
    }
    fn crash_after_next_snapshot_write(&mut self) -> bool {
        self.inner.crash_after_next_snapshot_write()
    }
}

#[test]
fn no_scenario_needs_a_long_lived_access_token() {
    let mut h = ShortLived {
        inner: MemoryHarness::new(),
        used: Spent::default(),
    };
    let failed: Vec<_> = run_all(&mut h)
        .into_iter()
        .filter_map(|(name, r)| r.err().map(|e| format!("{name}: {e}")))
        .collect();
    assert!(
        failed.is_empty(),
        "failed with short-lived tokens: {failed:?}"
    );
}
