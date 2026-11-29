#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
set -eu
cd "$(dirname "$0")/.."
legacy=d9a7b203fadb0e1c0f4904a569ecf0de6520cfca
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
git archive "$legacy" | tar -x -C "$scratch"
# The harness adds only this test to the archived sources. Use a valid v1
# envelope/key so the result measures the old body decoder, not v2 routing.
cat >> "$scratch/crates/privatale-core/src/native_store/sync/tests.rs" <<'RS'

#[test]
fn legacy_typed_body_blocks_cursor() {
    for kind in [sync_item_v1::Kind::Change, sync_item_v1::Kind::Snapshot] {
        let f = Fixture::new();
        let mut store = f.create();
        let plain = doc(&store).snapshot().unwrap();
        let mut marked = plain.clone();
        marked.bytes = [b"PTT1\0\x01\0\x01\0\x01".as_slice(), &plain.bytes].concat();
        let mut first = delivery(&marked, 1);
        first.item.context.kind = kind;
        first.item.context.covers_up_to_seq = (kind == sync_item_v1::Kind::Snapshot).then_some(0);
        first.item.ciphertext = sync_item_v1::seal(&A,&first.item.context,&marked.bytes).unwrap();
        // Same kind, key, routing and Loro bytes without the ten-byte header.
        let control = Fixture::new();
        let mut baseline = control.create();
        let mut unmarked = first.clone();
        unmarked.item.ciphertext = sync_item_v1::seal(&A,&unmarked.item.context,&plain.bytes).unwrap();
        control.transport().receive(&unmarked).unwrap();
        assert_eq!(baseline.apply_next(&A,1).unwrap(), ApplyResult::Applied(1));
        f.transport().receive(&first).unwrap();
        f.transport().receive(&delivery(&plain,2)).unwrap();
        for _ in 0..2 {
            assert!(matches!(store.apply_next(&A,1),Err(Error::InvalidDocument)));
            assert_eq!(store.cursor().unwrap(),0);
            assert_eq!(f.transport().pending().unwrap(),2);
            assert!(store.load(ID).unwrap().is_none());
        }
    }
}
RS
export CARGO_TARGET_DIR="$scratch/target"
cd "$scratch"
cargo test --locked --offline -p privatale-core --features native-store --lib legacy_typed_body_blocks_cursor
