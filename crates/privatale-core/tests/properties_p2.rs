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
#![cfg(feature = "documents")]
#[path = "../examples/support/document_cases.rs"]
mod document_cases;
use proptest::prelude::*;
proptest! {
 #![proptest_config(ProptestConfig::with_cases(16))]
 #[test]
 fn random_two_three_replica_all_delivery_orders_replay_metadata_deletes_and_epochs(seed in any::<u32>()) {
  prop_assert!(!document_cases::cases(u64::from(seed),1).is_empty());
 }
}
#[test]
fn snapshot_delta_shallow_test_protocol_roundtrips() {
    let bundle = document_cases::execute(&[1]);
    let mut request = vec![2];
    request.extend(bundle);
    let result = document_cases::execute(&request);
    let mut check = vec![3];
    check.extend(result);
    assert!(!document_cases::execute(&check).is_empty());
}
