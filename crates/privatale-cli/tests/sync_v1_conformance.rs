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
use privatale_cli::sync_v1::{MemoryHarness, conformance::run_all};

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
    assert_eq!(results.len(), 16);
}
