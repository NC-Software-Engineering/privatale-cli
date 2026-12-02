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
# Exercise both directions using the historical writer and decoder.
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
export PT_JOURNAL_FIXTURE="$work/profile"
mkdir -p "$PT_JOURNAL_FIXTURE" "$work/legacy"
git archive 0ff32c3 | tar -x -C "$work/legacy"
cat >> "$work/legacy/crates/privatale-core/src/native_store/sync/tests.rs" <<'RS'

#[test]
fn historical_journal_exchange() {
    let path = PathBuf::from(std::env::var_os("PT_JOURNAL_FIXTURE").unwrap());
    if !path.join("original").exists() {
        let f = Fixture::new();
        let mut s = f.create();
        let mut entry = doc(&s);
        let first = s.local_commit(&entry,None,&A,1).unwrap();
        s.mark_sent(&[first.item_id]).unwrap();
        entry.splice(0,0,"later ").unwrap();
        s.local_commit(&entry,Some(first.revision),&A,1).unwrap();
        assert_eq!(s.search_journal("later").unwrap(), [ID]);
        drop(s);
        fs::rename(f.path(),path.join("original")).unwrap();
        return;
    }
    let old = path.join("original");
    let mut store = SyncStore::new(Store::open(&old,&K,O,D,M,budget()).unwrap()).unwrap();
    let mut items = LockedMailbox::open(&old,O).unwrap().outbox().unwrap();
    let mut typed = items.pop().unwrap();
    typed.ciphertext = fs::read(path.join("new-item")).unwrap();
    assert_eq!(Ring::new(&A,1,&Default::default()).open(&typed.context,&typed.ciphertext),
               Err(Error::UnsupportedBody));
    let before = store.load(ID).unwrap().unwrap().entry.version();
    MailboxTransport::open(&old,O).unwrap().receive(&Delivery {seq:1,item:typed}).unwrap();
    assert_eq!(store.apply_next(&A,1).unwrap(),ApplyResult::Waiting(1));
    assert_eq!(store.parked_items().unwrap(),1);
    assert_eq!(store.load(ID).unwrap().unwrap().entry.version(),before);
}
RS
# Old and current packages have identical package names and different sources.
# Keep the historical compiler output apart from the active workspace.
old_target=${CARGO_TARGET_DIR:-"$work"}/legacy-journal
( cd "$work/legacy" && CARGO_TARGET_DIR="$old_target" cargo test --locked --offline -p privatale-core --features native-store --lib historical_journal_exchange )
cp -a "$PT_JOURNAL_FIXTURE/original" "$PT_JOURNAL_FIXTURE/live"
cargo test --locked --offline -p privatale-core --features native-store --lib journal_migrates_historical_fixture -- --ignored
( cd "$work/legacy" && CARGO_TARGET_DIR="$old_target" cargo test --locked --offline -p privatale-core --features native-store --lib historical_journal_exchange )
