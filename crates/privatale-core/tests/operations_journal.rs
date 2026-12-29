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
//! The journal operations of the shared layer on the native store, without
//! an agent: results, error codes and the order of the checks.
#![cfg(all(target_os = "linux", feature = "native-store"))]

use privatale_core::{
    documents::{Budget, DocumentId, Entry, Replica},
    native_store::{Store, SyncStore},
    operations::{
        self, Code, Host, Key, format_id,
        journal::{self, Forgotten, List, PageRequest, ReviewAction, Saved},
    },
    references::TargetState,
};
use serde_json::{Value, json};
use std::{cell::Cell, collections::BTreeMap, fs, os::unix::fs::DirBuilderExt, path::PathBuf};

const DB_KEY: [u8; 32] = [17; 32];
const OWNER: [u8; 16] = [42; 16];
const DEVICE: [u8; 16] = [43; 16];
const MARKER: [u8; 32] = [44; 32];
const AMK: [u8; 32] = [45; 32];
const KEY: Key = Key {
    amk: &AMK,
    version: 1,
};
const BUDGET: Budget = Budget {
    encoded_bytes: 1 << 20,
    text_bytes: 1 << 18,
};
const MISSING: &str = "00000000000000000000000000000001";

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let mut n = [0; 16];
        getrandom::fill(&mut n).unwrap();
        let dir =
            std::env::temp_dir().join(format!("privatale-operations-{:x}", u128::from_be_bytes(n)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
    /// A profile without an account.
    fn local(&self) -> SyncStore {
        let mut store = self.account();
        assert!(store.keep_local().unwrap());
        store
    }
    /// A store that queues its changes for a server.
    fn account(&self) -> SyncStore {
        let store = Store::create(&self.0.join("db"), &DB_KEY, OWNER, DEVICE, MARKER, BUDGET);
        SyncStore::new(store.unwrap()).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A clock that moves one second for each reading, and IDs in sequence.
#[derive(Default)]
struct Fake {
    time: Cell<u64>,
    ids: Cell<u8>,
    clock_fails: Cell<bool>,
    ids_fail: Cell<bool>,
}
impl privatale_core::ports::EntropySource for &Fake {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), privatale_core::sync_item_v1::Error> {
        bytes[0] = 1;
        Err(privatale_core::sync_item_v1::Error::EntropyUnavailable)
    }
}
impl Host for Fake {
    fn now_ms(&self) -> operations::Result<u64> {
        if self.clock_fails.get() {
            return Err("E_CLOCK".into());
        }
        self.time.set(self.time.get() + 1000);
        Ok(1_800_000_000_000 + self.time.get())
    }
    fn new_id(&self) -> operations::Result<DocumentId> {
        if self.ids_fail.get() {
            return privatale_core::ports::new_id(&mut { self }).map_err(|_| "E_ENTROPY".into());
        }
        self.ids.set(self.ids.get() + 1);
        Ok([self.ids.get(); 16])
    }
}

fn add(store: &mut SyncStore, host: &Fake, date: &str, body: &str, parent: Option<&str>) -> String {
    let draft = journal::draft(store, host, date, body, parent).unwrap();
    format_id(&journal::add(store, host, KEY, draft).unwrap())
}

fn revision(store: &SyncStore, id: &str) -> Option<u64> {
    Some(journal::revision(store, id).unwrap())
}

fn json_of(value: &impl serde::Serialize) -> Value {
    serde_json::to_value(value).unwrap()
}

fn page(store: &SyncStore, request: Value, list: List) -> operations::Result<Value> {
    let request = PageRequest::parse(&request.to_string())?;
    journal::page(store, &request, list, None).map(|page| json_of(&page))
}

fn ids(page: &Value) -> Vec<&str> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect()
}

#[derive(Default)]
struct Files {
    noted: Vec<(DocumentId, usize)>,
    discarded: Vec<DocumentId>,
    fail: bool,
}
impl journal::Media for Files {
    fn note_purge(
        &mut self,
        id: DocumentId,
        blobs: impl FnOnce() -> operations::Result<Vec<DocumentId>>,
    ) -> operations::Result<()> {
        if self.fail {
            return Err("E_MEDIA".into());
        }
        self.noted.push((id, blobs()?.len()));
        Ok(())
    }
    fn discard_purged(&mut self, id: DocumentId) -> operations::Result<()> {
        self.discarded.push(id);
        Ok(())
    }
}

#[test]
fn a_record_is_added_read_and_edited_with_the_revision_it_was_read_at() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();

    assert_eq!(
        journal::draft(&store, &host, "2026-13-01", "text", None).err(),
        Some(Code::DATE)
    );
    // The date is checked before an ID is taken.
    assert_eq!(host.ids.get(), 0);
    let id = add(&mut store, &host, "2026-12-07", "first", None);
    assert_eq!(id, format_id(&[1; 16]));

    let shown = journal::show(&store, &id).unwrap();
    assert_eq!(shown.body, "first");
    assert_eq!(Some(shown.revision), revision(&store, &id));
    assert_eq!(journal::begin_edit(&store, &id).unwrap(), shown);

    for bad in ["", "xyz", "0A000000000000000000000000000001"] {
        assert_eq!(journal::show(&store, bad).err(), Some(Code::ID), "{bad}");
    }
    assert_eq!(journal::show(&store, MISSING).err(), Some(Code::NOT_FOUND));

    let at = Some(shown.revision);
    let stale = Some(shown.revision + 1);
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, at, "first"),
        Ok(Saved::Unchanged)
    );
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, stale, "second"),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, None, "second"),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, at, "second"),
        Ok(Saved::Saved)
    );
    assert_eq!(journal::show(&store, &id).unwrap().body, "second");
    assert_ne!(revision(&store, &id), at);
    // A write based on the revision before the edit is refused.
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, at, "third"),
        Err(Code::STALE_REVISION)
    );

    let at = revision(&store, &id);
    assert_eq!(
        journal::edit_date(&mut store, &host, KEY, &id, at, "2026-02-30"),
        Err(Code::DATE)
    );
    assert_eq!(
        journal::edit_date(&mut store, &host, KEY, &id, at, "2026-12-07"),
        Ok(Saved::Unchanged)
    );
    assert_eq!(
        journal::edit_date(&mut store, &host, KEY, &id, at, "2026-11"),
        Ok(Saved::Saved)
    );
    let described = journal::describe(&store, &id, "id,text", |_, _| panic!("not asked")).unwrap();
    assert_eq!(
        json_of(&described),
        json!({"id": id, "revision": revision(&store, &id), "date": "2026-11",
               "deleted": false, "needsReview": false, "text": "second"})
    );

    let at = revision(&store, &id);
    for (patch, code) in [
        ("{", Code::USAGE),
        (r#"{"find":"second"}"#, Code::USAGE),
        (r#"{"find":"second","replace":"x","more":1}"#, Code::USAGE),
        (r#"{"find":"absent","replace":"x"}"#, Code::FIND_MATCH),
        (r#"{"find":"","replace":"x"}"#, Code::FIND_MATCH),
    ] {
        assert_eq!(
            journal::edit_replace(&mut store, &host, KEY, &id, at, patch),
            Err(code),
            "{patch}"
        );
    }
    let patch = r#"{"find":"sec","replace":"beac"}"#;
    assert_eq!(
        journal::edit_replace(&mut store, &host, KEY, &id, at, patch),
        Ok(Saved::Saved)
    );
    assert_eq!(journal::show(&store, &id).unwrap().body, "beacond");
}

#[test]
fn a_parent_must_exist_be_out_of_trash_and_not_be_a_descendant() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let root = add(&mut store, &host, "2026-12-01", "root", None);
    let child = add(&mut store, &host, "2026-12-02", "child", Some(&root));
    let grandchild = add(&mut store, &host, "2026-12-03", "grandchild", Some(&child));
    let other = add(&mut store, &host, "2026-12-04", "other", None);

    assert_eq!(journal::begin_new(&store, None), Ok(()));
    assert_eq!(journal::begin_new(&store, Some(&root)), Ok(()));
    assert_eq!(journal::begin_new(&store, Some("x")), Err(Code::ID));
    assert_eq!(
        journal::begin_new(&store, Some(MISSING)),
        Err(Code::NOT_FOUND)
    );
    assert_eq!(
        journal::draft(&store, &host, "", "text", Some(MISSING)).err(),
        Some(Code::NOT_FOUND)
    );

    let at = revision(&store, &root);
    for parent in [&root, &child, &grandchild] {
        assert_eq!(
            journal::move_to(&mut store, &host, KEY, &root, at, Some(parent)),
            Err(Code::PARENT_CYCLE),
            "under {parent}"
        );
    }
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &root, at, None),
        Ok(Saved::Unchanged)
    );
    let at = revision(&store, &grandchild);
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &grandchild, at, Some(&child)),
        Ok(Saved::Unchanged)
    );
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &grandchild, at, Some(&other)),
        Ok(Saved::Saved)
    );
    // The former ancestor can now go under its former descendant.
    let at = revision(&store, &root);
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &root, at, Some(&grandchild)),
        Ok(Saved::Saved)
    );

    let tree = page(&store, json!({"tree": true}), List::Journal).unwrap();
    let places: Vec<_> = tree["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_str().unwrap(),
                row["depth"].as_u64().unwrap(),
                row["parent"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        places,
        [
            (other.as_str(), 0, None),
            (grandchild.as_str(), 1, Some(other.as_str())),
            (root.as_str(), 2, Some(grandchild.as_str())),
            (child.as_str(), 3, Some(root.as_str())),
        ]
    );
    assert_eq!(tree["items"][0]["parentState"], Value::Null);
    assert_eq!(tree["items"][1]["parentState"], "active");
    assert_eq!(tree["items"][1]["storedParent"], other.as_str());

    // A parent in trash takes no new children; its row leaves the tree and
    // its child is shown at the root with the stored parent kept.
    let at = revision(&store, &other);
    assert_eq!(
        journal::remove(&mut store, &host, KEY, &other, at),
        Ok(Saved::Saved)
    );
    assert_eq!(journal::begin_new(&store, Some(&other)), Err(Code::DELETED));
    let at = revision(&store, &child);
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &child, at, Some(&other)),
        Err(Code::DELETED)
    );
    let tree = page(&store, json!({"tree": true}), List::Journal).unwrap();
    assert_eq!(ids(&tree), [&grandchild, &root, &child]);
    assert_eq!(tree["items"][0]["depth"], 0);
    assert_eq!(tree["items"][0]["parent"], Value::Null);
    assert_eq!(tree["items"][0]["storedParent"], other.as_str());
    assert_eq!(tree["items"][0]["parentState"], "trashed");

    let children = page(&store, json!({"parent": root}), List::Journal).unwrap();
    assert_eq!(ids(&children), [&child]);
}

#[test]
fn trash_restore_purge_and_forget_follow_the_contract() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let mut files = Files::default();
    let kept = add(&mut store, &host, "2026-12-01", "kept", None);
    let id = add(&mut store, &host, "2026-12-02", "gone", None);

    let at = revision(&store, &id);
    assert_eq!(
        journal::purge(&mut store, &host, KEY, &id, at, false, &mut files),
        Err(Code::NOT_DELETED)
    );
    assert_eq!(
        journal::remove(&mut store, &host, KEY, &id, at),
        Ok(Saved::Saved)
    );
    let at = revision(&store, &id);
    // Repeating the removal is not an error, but every other write is.
    assert_eq!(
        journal::remove(&mut store, &host, KEY, &id, at),
        Ok(Saved::Saved)
    );
    let at = revision(&store, &id);
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, at, "again"),
        Err(Code::DELETED)
    );
    assert_eq!(
        journal::edit_date(&mut store, &host, KEY, &id, at, "2026"),
        Err(Code::DELETED)
    );
    assert_eq!(
        journal::move_to(&mut store, &host, KEY, &id, at, None),
        Err(Code::DELETED)
    );
    assert_eq!(journal::begin_edit(&store, &id).err(), Some(Code::DELETED));
    // Reading a record in trash stays possible.
    assert_eq!(journal::show(&store, &id).unwrap().body, "gone");

    let trash = page(&store, json!({}), List::Trash).unwrap();
    assert_eq!(
        trash,
        json!({"items": [{"id": id, "date": "2026-12-02", "revision": at.unwrap(),
                          "deleted": true, "needsReview": false}],
               "nextCursor": null})
    );
    assert_eq!(
        ids(&page(&store, json!({}), List::Journal).unwrap()),
        [&kept, &id]
    );
    for request in [json!({"tree": true}), json!({"parent": kept})] {
        assert_eq!(page(&store, request, List::Trash), Err(Code::USAGE));
    }

    assert_eq!(journal::trash_revision(&store, &id), Ok(at.unwrap()));
    assert_eq!(
        journal::trash_restore(&mut store, &host, KEY, &id, None),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        journal::trash_restore(&mut store, &host, KEY, &id, at),
        Ok(())
    );
    assert_eq!(
        page(&store, json!({}), List::Trash).unwrap()["items"],
        json!([])
    );
    // Restoring a record that is not in trash changes nothing.
    let at = revision(&store, &id);
    assert_eq!(
        journal::trash_restore(&mut store, &host, KEY, &id, at),
        Ok(())
    );
    assert_eq!(revision(&store, &id), at);

    assert_eq!(
        journal::remove(&mut store, &host, KEY, &id, at),
        Ok(Saved::Saved)
    );
    let at = revision(&store, &id);
    files.fail = true;
    assert_eq!(
        journal::purge(&mut store, &host, KEY, &id, at, false, &mut files),
        Err("E_MEDIA".into())
    );
    assert_eq!(revision(&store, &id), at, "a refused purge stores nothing");
    files.fail = false;
    assert_eq!(
        journal::purge(&mut store, &host, KEY, &id, None, false, &mut files),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        journal::purge(&mut store, &host, KEY, &id, at, false, &mut files),
        Ok(())
    );
    let raw = operations::parse_id(&id).unwrap();
    assert_eq!(files.noted, [(raw, 0)]);
    assert_eq!(
        files.discarded,
        [raw],
        "without an account the files go now"
    );
    assert_eq!(journal::show(&store, &id).err(), Some(Code::NOT_FOUND));
    assert_eq!(journal::trash_revision(&store, &id), Err(Code::PURGED));
    assert_eq!(
        journal::trash_restore(&mut store, &host, KEY, &id, at),
        Err(Code::PURGED)
    );
    assert_eq!(
        journal::trash_revision(&store, MISSING),
        Err(Code::NOT_FOUND)
    );

    // Forget: the account is asked only after the revision check.
    let at = revision(&store, &kept);
    assert_eq!(
        journal::forget(&mut store, KEY, &kept, None, || panic!("not asked")),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        journal::forget(&mut store, KEY, &kept, at, || Err("E_ACCOUNT".into())),
        Err("E_ACCOUNT".into())
    );
    // An account that appeared after this store was opened without one.
    assert_eq!(
        journal::forget(&mut store, KEY, &kept, at, || Ok(true)),
        Err(Code::RELOCK)
    );
    assert_eq!(
        journal::forget(&mut store, KEY, &kept, at, || Ok(false)),
        Ok(Forgotten::Done)
    );
    assert_eq!(journal::show(&store, &kept).unwrap().body, "kept");
}

#[test]
fn a_store_with_an_account_queues_the_forget_and_keeps_purged_files_for_the_sync() {
    let f = Fixture::new();
    let mut store = f.account();
    let host = Fake::default();
    let mut files = Files::default();
    let kept = add(&mut store, &host, "2026-12-01", "text", None);
    let id = add(&mut store, &host, "2026-12-02", "gone", None);

    let at = revision(&store, &kept);
    assert_eq!(
        journal::forget(&mut store, KEY, &kept, at, || Ok(true)),
        Ok(Forgotten::Pending)
    );
    assert_eq!(journal::show(&store, &kept).unwrap().body, "text");
    assert_eq!(journal::reviews(&store), Ok(Vec::new()));

    let at = revision(&store, &id);
    assert_eq!(
        journal::remove(&mut store, &host, KEY, &id, at),
        Ok(Saved::Saved)
    );
    let trash = page(&store, json!({}), List::Trash).unwrap();
    assert!(
        trash["items"][0]["purgeEligibleAt"].as_u64().is_some(),
        "{trash}"
    );
    let at = revision(&store, &id);
    assert_eq!(
        journal::purge(&mut store, &host, KEY, &id, at, false, &mut files),
        Ok(())
    );
    assert_eq!(files.noted.len(), 1);
    assert!(files.discarded.is_empty());
    assert_eq!(journal::trash_revision(&store, &id), Err(Code::PURGED));
}

#[test]
fn pages_follow_the_date_order_and_refuse_bad_requests() {
    let f = Fixture::new();
    let mut store = f.local();
    let invalid = PageRequest {
        limit: Some(0),
        tag: Some("fruit".into()),
        ..Default::default()
    };
    assert_eq!(
        journal::filtered_page(&store, &invalid, List::Journal, |_| Err("E_PATH".into())),
        Err("E_PATH".into())
    );
    let host = Fake::default();
    let march = add(&mut store, &host, "2026-03-05", "march", None);
    let may = add(&mut store, &host, "2026-05", "may", None);
    let year = add(&mut store, &host, "2025", "year", None);
    let undated = add(&mut store, &host, "", "undated", None);

    let all = page(&store, json!({}), List::Journal).unwrap();
    assert_eq!(ids(&all), [&year, &march, &may]);
    assert_eq!(all["nextCursor"], Value::Null);
    assert_eq!(
        ids(&page(&store, json!({"undated": true}), List::Journal).unwrap()),
        [&undated]
    );
    assert_eq!(
        ids(&page(&store, json!({"since": "2026-04"}), List::Journal).unwrap()),
        [&may]
    );
    assert_eq!(
        ids(&page(&store, json!({"until": "2026-03"}), List::Journal).unwrap()),
        [&year, &march]
    );

    let first = page(&store, json!({"limit": 2}), List::Journal).unwrap();
    assert_eq!(ids(&first), [&year, &march]);
    let cursor = first["nextCursor"].as_str().unwrap();
    assert_eq!(cursor.split('/').count(), 4);
    let second = page(&store, json!({"limit": 2, "cursor": cursor}), List::Journal).unwrap();
    assert_eq!(ids(&second), [&may]);
    assert_eq!(second["nextCursor"], Value::Null);

    let rows = json_of(&journal::list(&store).unwrap());
    assert_eq!(rows.as_array().unwrap().len(), 3);
    assert_eq!(
        rows[0],
        json!({"id": year, "date": "2025", "revision": revision(&store, &year),
               "deleted": false, "needsReview": false})
    );

    for request in [
        json!({"limit": 0}),
        json!({"limit": 1001}),
        json!({"limit": "2"}),
        json!({"unknown": 1}),
        json!({"since": "2026-13"}),
        json!({"since": "2026-05", "until": "2026-04"}),
        json!({"undated": true, "since": "2026"}),
        json!({"cursor": "x"}),
        json!({"cursor": "2026-01-01/2026-01-01/x/00000000000000000000000000000001"}),
        json!({"cursor": "2026-01-02/2026-01-01/1/00000000000000000000000000000001"}),
        json!("2026"),
        json!(null),
    ] {
        assert_eq!(
            page(&store, request.clone(), List::Journal),
            Err(Code::USAGE),
            "{request}"
        );
    }
    assert_eq!(
        page(&store, json!({"parent": "x"}), List::Journal),
        Err(Code::ID)
    );

    // A module list takes exact days and its own two-part cursor.
    for request in [
        json!({"undated": true}),
        json!({"since": "2026-03"}),
        json!({"tree": true}),
        json!({"cursor": cursor}),
    ] {
        assert_eq!(
            page(&store, request.clone(), List::Module),
            Err(Code::USAGE),
            "{request}"
        );
    }
    // It lists only records dated with one exact day.
    let later = add(&mut store, &host, "2026-03-09", "later", None);
    let module = page(&store, json!({"limit": 1}), List::Module).unwrap();
    assert_eq!(ids(&module), [&march]);
    let cursor = module["nextCursor"].as_str().unwrap();
    assert_eq!(cursor, format!("2026-03-05/{march}"));
    let rest = page(&store, json!({"cursor": cursor}), List::Module).unwrap();
    assert_eq!(ids(&rest), [&later]);
    assert_eq!(rest["nextCursor"], Value::Null);
    // The journal accepts the two-part cursor of an old client the same way.
    let old = page(&store, json!({"cursor": cursor}), List::Journal).unwrap();
    assert_eq!(ids(&old), [&later]);
}

#[test]
fn search_takes_a_phrase_or_a_query_and_loads_the_catalogue_only_for_a_tag() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let apple = add(&mut store, &host, "2026-03-05", "green apple", None);
    add(&mut store, &host, "2026-03-06", "red pear", None);
    let no_catalog = || -> operations::Result<_> { panic!("no tag term") };

    assert_eq!(
        json_of(&journal::search(&store, "", "green apple", no_catalog).unwrap()),
        json!({"ids": [apple]})
    );
    assert_eq!(
        journal::search(&store, "query", "apple", no_catalog)
            .unwrap()
            .ids,
        [apple.as_str()]
    );
    assert_eq!(
        journal::search(&store, "words", "apple", no_catalog),
        Err(Code::USAGE)
    );
    assert_eq!(
        journal::search(&store, "query", "\"open", no_catalog),
        Err(Code::QUERY)
    );
    for phrase in ["", "  ", "a\u{7}b"] {
        assert_eq!(
            journal::search(&store, "", phrase, no_catalog),
            Err(Code::STORE),
            "{phrase:?}"
        );
    }
    let asked = Cell::new(0);
    let found = journal::search(&store, "query", "tag:fruit", || {
        asked.set(asked.get() + 1);
        Ok(None)
    });
    assert_eq!(found.unwrap().ids, Vec::<String>::new());
    assert_eq!(asked.get(), 1);
    assert_eq!(
        journal::search(&store, "query", "tag:fruit", || Err("E_PATH".into())),
        Err("E_PATH".into())
    );
}

#[test]
fn show_json_and_view_report_links_as_the_stores_know_them() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let target = add(&mut store, &host, "2026-03-05", "target", None);
    let trashed = add(&mut store, &host, "2026-03-06", "trashed", None);
    let at = revision(&store, &trashed);
    journal::remove(&mut store, &host, KEY, &trashed, at).unwrap();
    let contact = format_id(&[9; 16]);
    let body = format!(
        "see [a](privatale:journal/{target}), [b](privatale:journal/{trashed}), \
         [c](privatale:journal/{MISSING}) and [d](privatale:contacts/{contact})"
    );
    let id = add(&mut store, &host, "2026-03-07", &body, None);

    let asked = Cell::new(0);
    let view = journal::view(&store, &id, |label, docs| {
        asked.set(asked.get() + 1);
        assert_eq!(label, "contacts");
        Ok(vec![TargetState::Unknown; docs.len()])
    })
    .unwrap();
    assert_eq!(asked.get(), 1);
    assert_eq!(
        view.body,
        format!(
            "{body}\n[contacts/{contact}: unknown]\n[journal/{target}: active]\
             \n[journal/{trashed}: trashed]\n[journal/{MISSING}: unknown]"
        )
    );
    assert_eq!(Some(view.revision), revision(&store, &id));
    assert_eq!(
        journal::view(&store, &id, |_, _| Err("E_PERMISSIONS".into())).err(),
        Some("E_PERMISSIONS".into())
    );
    assert_eq!(
        journal::view(&store, &target, |_, _| panic!("no links"))
            .unwrap()
            .body,
        "target"
    );

    let link = journal::Backlink {
        id: format!("journal/{id}"),
        state: Some("active"),
    };
    // No field named: backlinks are looked up, shown when there are any, and
    // a failed lookup is not an error.
    let described = journal::describe(&store, &target, "", |asked, by_name| {
        assert_eq!(format_id(&asked), target);
        assert!(!by_name);
        Ok(vec![link.clone()])
    });
    assert_eq!(
        json_of(&described.unwrap())["backlinks"],
        json!([{"id": format!("journal/{id}"), "state": "active"}])
    );
    for result in [Ok(Vec::new()), Err("E_RESTORE_REQUIRED".into())] {
        let described = journal::describe(&store, &target, "", |_, _| result.clone()).unwrap();
        assert_eq!(described.backlinks, None);
        assert_eq!(described.text, None);
    }
    // Named: an empty list is shown and a failure is reported.
    let described = journal::describe(&store, &target, "id,backlinks", |_, by_name| {
        assert!(by_name);
        Ok(Vec::new())
    });
    assert_eq!(json_of(&described.unwrap())["backlinks"], json!([]));
    assert_eq!(
        journal::describe(&store, &target, "backlinks,text", |_, _| Err(
            "E_STORE".into()
        ))
        .err(),
        Some(Code::STORE)
    );
    // Other fields named: no lookup at all.
    let described = journal::describe(&store, &target, "revision", |_, _| panic!("not asked"));
    assert_eq!(described.unwrap().backlinks, None);
}

#[test]
fn entropy_failure_leaves_both_the_account_and_outbox_empty() {
    let f = Fixture::new();
    let store = f.account();
    let host = Fake::default();
    host.ids_fail.set(true);
    assert_eq!(
        journal::draft(&store, &host, "2026-03-06", "new", None).err(),
        Some("E_ENTROPY".into())
    );
    assert!(store.document_ids(1).unwrap().is_empty());
    assert!(
        privatale_core::native_store::LockedMailbox::open(&f.0.join("db"), OWNER)
            .unwrap()
            .queued()
            .unwrap()
            .is_empty()
    );
}
#[test]
fn a_failing_clock_or_random_source_stops_the_operation_before_it_stores() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let id = add(&mut store, &host, "2026-03-05", "text", None);
    let at = revision(&store, &id);

    host.ids_fail.set(true);
    assert_eq!(
        journal::draft(&store, &host, "2026-03-06", "new", None).err(),
        Some("E_ENTROPY".into())
    );
    host.ids_fail.set(false);
    host.clock_fails.set(true);
    assert_eq!(
        journal::draft(&store, &host, "2026-03-06", "new", None).err(),
        Some("E_CLOCK".into())
    );
    assert_eq!(
        journal::edit(&mut store, &host, KEY, &id, at, "changed"),
        Err("E_CLOCK".into())
    );
    assert_eq!(
        journal::remove(&mut store, &host, KEY, &id, at),
        Err("E_CLOCK".into())
    );
    assert_eq!(journal::show(&store, &id).unwrap().body, "text");
    assert_eq!(revision(&store, &id), at);
    assert_eq!(journal::list(&store).unwrap().len(), 1);
}

/// Move the record to trash here and edit its text on another device at the
/// same time, then receive that edit.
fn delete_during_an_edit(store: &mut SyncStore, host: &Fake, id: &str) {
    let raw = operations::parse_id(id).unwrap();
    let base = store.load(raw).unwrap().unwrap().entry.snapshot().unwrap();
    let replica = Replica {
        device_id: [91; 16],
        peer_id: 91,
    };
    let mut other = Entry::from_snapshot(&base, replica, BUDGET).unwrap();
    other.splice(0, 0, "edited ").unwrap();
    let at = revision(store, id);
    journal::remove(store, host, KEY, id, at).unwrap();
    let mut saved = store.load(raw).unwrap().unwrap();
    saved.entry.apply(&other.snapshot().unwrap()).unwrap();
    store
        .local_commit(&saved.entry, Some(saved.revision), &AMK, 1)
        .unwrap();
}

#[test]
fn a_record_deleted_on_one_device_and_edited_on_another_is_settled_by_a_choice() {
    for choice in ["keep-deleted", "restore"] {
        let f = Fixture::new();
        let mut store = f.account();
        let host = Fake::default();
        let id = add(&mut store, &host, "2026-03-05", "text", None);
        delete_during_an_edit(&mut store, &host, &id);
        let row = |store: &SyncStore| json_of(&journal::list(store).unwrap())[0].clone();
        let before = row(&store);
        assert_eq!(
            (&before["deleted"], &before["needsReview"]),
            (&json!(true), &json!(true))
        );
        let at = revision(&store, &id);
        assert_eq!(
            journal::trash_restore(&mut store, &host, KEY, &id, at),
            Err(Code::TRASH_ENTRY_REVIEW_REQUIRED)
        );

        // A request that is wrong in several ways gets the first code.
        let resolve = |store: &mut SyncStore, id: &str, at, choice: &str| {
            journal::resolve_entry_review(store, &host, KEY, id, at, choice)
        };
        for (id, at, choice, code) in [
            ("x", None, "other", Code::ID),
            (MISSING, None, "other", Code::PROTOCOL),
            (MISSING, None, choice, Code::NOT_FOUND),
            (&id, None, choice, Code::STALE_REVISION),
            (&id, at.map(|n| n - 1), choice, Code::STALE_REVISION),
        ] {
            assert_eq!(resolve(&mut store, id, at, choice), Err(code));
        }
        host.clock_fails.set(true);
        assert_eq!(resolve(&mut store, &id, at, choice), Err("E_CLOCK".into()));
        host.clock_fails.set(false);
        assert_eq!(row(&store), before, "a refused decision stores nothing");

        assert_eq!(resolve(&mut store, &id, at, choice), Ok(()));
        let after = row(&store);
        assert_eq!(after["deleted"], json!(choice == "keep-deleted"));
        assert_eq!(after["needsReview"], json!(false));
        assert_eq!(journal::show(&store, &id).unwrap().body, "edited text");

        // The decision is made once. A record in trash can then be restored.
        let at = revision(&store, &id);
        assert_eq!(resolve(&mut store, &id, at, choice), Err(Code::REVIEW));
        assert_eq!(revision(&store, &id), at);
        assert_eq!(
            journal::trash_restore(&mut store, &host, KEY, &id, at),
            Ok(())
        );
        assert_eq!(row(&store)["deleted"], json!(false));
    }
}

#[test]
fn a_record_without_a_concurrent_edit_has_nothing_to_settle() {
    let f = Fixture::new();
    let mut store = f.local();
    let host = Fake::default();
    let id = add(&mut store, &host, "2026-03-05", "text", None);
    for _ in 0..2 {
        let at = revision(&store, &id);
        assert_eq!(
            journal::resolve_entry_review(&mut store, &host, KEY, &id, at, "restore"),
            Err(Code::REVIEW)
        );
        journal::remove(&mut store, &host, KEY, &id, at).unwrap();
    }
    let at = revision(&store, &id);
    journal::purge(
        &mut store,
        &host,
        KEY,
        &id,
        at,
        false,
        &mut Files::default(),
    )
    .unwrap();
    assert_eq!(
        journal::resolve_entry_review(&mut store, &host, KEY, &id, at, "restore"),
        Err(Code::PURGED)
    );
}

#[test]
fn a_review_decision_names_the_review_it_was_made_about() {
    let f = Fixture::new();
    let mut store = f.account();
    let host = Fake::default();
    let id = add(&mut store, &host, "2026-03-05", "text", None);
    let at = revision(&store, &id);
    assert_eq!(
        journal::select_review(&store, "x", at, Some(1), "keep-copy"),
        Err(Code::ID)
    );
    assert_eq!(
        journal::select_review(&store, &id, at, Some(1), "keep"),
        Err(Code::PROTOCOL)
    );
    assert_eq!(
        journal::select_review(&store, &id, at, Some(1), "keep-copy"),
        Err(Code::STALE_REVISION)
    );
    assert_eq!(
        ReviewAction::parse("accept-remote"),
        Ok(ReviewAction::AcceptRemote)
    );
    assert_eq!(
        ReviewAction::parse("keep-copy-without-unreadable"),
        Ok(ReviewAction::KeepCopyWithoutUnreadable)
    );

    // A sequence above 2^53-1 is a decimal string, so every client reads it exactly.
    let row = |sequence| journal::ReviewRow {
        source: id.clone(),
        revision: 3,
        sequence,
        purge: true,
    };
    assert_eq!(
        json_of(&row((1 << 53) - 1)),
        json!({"source": id, "revision": 3, "sequence": 9_007_199_254_740_991_u64, "purge": true})
    );
    assert_eq!(json_of(&row(1 << 63))["sequence"], "9223372036854775808");
}

#[test]
fn journal_tags_keep_stable_ids_and_refuse_conflicting_names_and_cycles() {
    use operations::tags::{self, Change};
    let fixture = Fixture::new();
    let mut store = fixture.local();
    let host = Fake::default();
    let create = |store: &mut SyncStore, name: &str, parent: Option<&str>| {
        tags::create(store, &host, KEY, name, parent)
    };
    assert_eq!(create(&mut store, "   ", None), Err(Code::USAGE));
    assert_eq!(
        create(&mut store, &"a".repeat(1025), None),
        Err(Code::USAGE)
    );
    let first = create(&mut store, "  work   notes ", None).unwrap();
    let id = first["id"].as_str().unwrap();
    assert_eq!(first["name"], "work notes");
    // An existing name wins before validation of an unused parent.
    assert_eq!(
        create(&mut store, "work notes", Some("bad")),
        Ok(first.clone())
    );
    let child = create(&mut store, "child", Some(id)).unwrap();
    let child_id = child["id"].as_str().unwrap();
    assert_eq!(
        tags::change(&mut store, &host, KEY, id, Change::Move(Some(child_id))),
        Err(Code::TAG_CYCLE)
    );
    assert_eq!(
        tags::change(
            &mut store,
            &host,
            KEY,
            child_id,
            Change::Rename("work  notes")
        ),
        Err(Code::TAG_NAME_TAKEN)
    );
    let cat = tags::catalog(&store, false).unwrap();
    assert_eq!(
        tags::list(&cat, 1, None).unwrap(),
        json!({"items":[first],"nextCursor":id})
    );
    assert_eq!(
        tags::list(&cat, 1, Some(id)).unwrap(),
        json!({"items":[child],"nextCursor":null})
    );
    assert_eq!(
        tags::purge(&mut store, &host, KEY, "bad", false),
        Err(Code::USAGE)
    );
    assert_eq!(
        tags::purge(&mut store, &host, KEY, child_id, true),
        Err(Code::NOT_DELETED)
    );
    let deleted = tags::change(&mut store, &host, KEY, child_id, Change::Delete).unwrap();
    assert_eq!(
        deleted,
        json!({"id":child_id,"status":"unknown","name":null})
    );
    assert_eq!(
        tags::purge(&mut store, &host, KEY, child_id, true).unwrap(),
        json!({"id":child_id,"purged":true})
    );
}

#[test]
fn summaries_show_the_start_of_the_text_the_creation_time_and_the_tags() {
    use operations::tags::{self, Change};
    let fixture = Fixture::new();
    let mut store = fixture.local();
    let tag_files = Fixture::new();
    let mut labels = tag_files.local();
    let host = Fake::default();
    let body = "# Ден\n\nпърви *важен*  ред\n\n- `код` [връзка](https://example.invalid)";
    let mut names = BTreeMap::new();
    let mut draft = journal::draft(&store, &host, "2026-03-20", body, None).unwrap();
    for name in ["work", "home"] {
        let tag = tags::create(&mut labels, &host, KEY, name, None).unwrap();
        names.insert(name, tag["id"].as_str().unwrap().to_owned());
        tags::set_named(&mut labels, &host, KEY, draft.entry_mut(), name).unwrap();
    }
    let first = format_id(&journal::add(&mut store, &host, KEY, draft).unwrap());
    let long = add(&mut store, &host, "2026-03-21", &"дълъг ".repeat(100), None);
    tags::change(&mut labels, &host, KEY, &names["home"], Change::Delete).unwrap();
    let revision_now = revision(&store, &long);
    journal::remove(&mut store, &host, KEY, &long, revision_now).unwrap();
    let cat = tags::catalog(&labels, false).unwrap();
    let ask = |ids: &[&str]| journal::summaries(&store, ids, &cat).map(|s| json_of(&s));
    let found = ask(&[&long, MISSING, &first]).unwrap();
    // The caller's order, a missing record left out, one from trash kept.
    assert_eq!(found.as_array().unwrap().len(), 2);
    assert_eq!(found[0]["id"], long.as_str());
    assert_eq!(found[0]["deleted"], true);
    assert!(found[0]["excerpt"].as_str().unwrap().chars().count() <= 160);
    assert_eq!(found[1]["excerpt"], "Ден първи важен ред код връзка");
    let created: u64 = found[1]["createdAt"].as_str().unwrap().parse().unwrap();
    assert!((1_800_000_000..1_800_000_100).contains(&created));
    let mut shown: Vec<_> = found[1]["tags"].as_array().unwrap().clone();
    shown.sort_by_key(|t| t["name"].as_str().is_none());
    assert_eq!(
        shown,
        [
            json!({"id":names["work"],"name":"work"}),
            json!({"id":names["home"],"name":null})
        ]
    );
    assert_eq!(ask(&["bad"]), Err("E_ID".into()));
    assert_eq!(ask(&vec![first.as_str(); 201]), Err(Code::USAGE));
}

#[test]
fn legacy_tag_migration_reuses_one_catalogue_id_and_can_resume_after_failure() {
    use operations::tags;
    let docs = Fixture::new();
    let catalogue = Fixture::new();
    let mut store = docs.account();
    let mut catalogue = catalogue.account();
    let host = Fake::default();
    let mut records = Vec::new();
    for name in ["work ", "work"] {
        let id = add(&mut store, &host, "", "text", None);
        let id = operations::parse_id(&id).unwrap();
        let mut item = store.load(id).unwrap().unwrap();
        item.entry.set_tag(name, true).unwrap();
        store
            .local_commit(&item.entry, Some(item.revision), &AMK, 1)
            .unwrap();
        records.push(id);
    }
    store.migrate_journal(&DB_KEY, &AMK).unwrap();
    host.ids_fail.set(true);
    assert_eq!(
        tags::migrate_names(&mut store, &mut catalogue, &host, KEY),
        Err("E_ENTROPY".into())
    );
    assert_eq!(store.pending_tag_names().unwrap(), records);
    host.ids_fail.set(false);
    tags::migrate_names(&mut store, &mut catalogue, &host, KEY).unwrap();
    let cat = tags::catalog(&catalogue, false).unwrap();
    let tag = cat.named("work").unwrap();
    assert_eq!(cat.tags.len(), 1);
    assert!(store.pending_tag_names().unwrap().is_empty());
    let revisions = || {
        records
            .iter()
            .map(|&id| store.load(id).unwrap().unwrap().revision)
            .collect::<Vec<_>>()
    };
    let before = revisions();
    for &id in &records {
        let item = store.load(id).unwrap().unwrap();
        assert!(item.entry.tags().unwrap().is_empty());
        assert!(item.entry.tag_references().unwrap()[&tag].1);
    }
    tags::migrate_names(&mut store, &mut catalogue, &host, KEY).unwrap();
    for (id, revision) in records.into_iter().zip(before) {
        assert_eq!(store.load(id).unwrap().unwrap().revision, revision);
    }
}

#[test]
fn finance_postings_balance_across_accounts_and_reject_invalid_writes() {
    use operations::finance::{self, Change, NewRecord};
    use privatale_core::documents::finance::Unit;
    let fixture = Fixture::new();
    let mut store = fixture.local();
    let host = Fake::default();
    let create = |store: &mut SyncStore, new| {
        finance::create(store, &host, KEY, new, "2026-03-05", |_| Ok(()))
    };
    let account = |store: &mut SyncStore, currency: &str, name: &str| {
        create(
            store,
            NewRecord::Account {
                name: name.into(),
                unit: Unit {
                    currency: currency.into(),
                    scale: 2,
                },
            },
        )
        .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let cash = account(&mut store, "EUR", "Cash");
    let bank = account(&mut store, "EUR", "Bank");
    let usd = account(&mut store, "USD", "USD");
    let posting =
        |debit: Option<&String>, credit: Option<&String>, amount: &str| NewRecord::Posting {
            debit: debit.cloned(),
            credit: credit.cloned(),
            amount: amount.into(),
        };
    let income = create(&mut store, posting(None, Some(&cash), "100")).unwrap();
    create(&mut store, posting(Some(&cash), None, "20.05")).unwrap();
    create(&mut store, posting(Some(&cash), Some(&bank), "30.10")).unwrap();
    assert_eq!(
        create(&mut store, posting(Some(&cash), Some(&usd), "1")),
        Err(Code::CURRENCY)
    );
    assert_eq!(
        create(&mut store, posting(Some(&cash), Some(&cash), "1")),
        Err(Code::FINANCE)
    );
    assert_eq!(
        create(&mut store, posting(None, Some(&cash), "1.001")),
        Err(Code::MONEY)
    );
    assert_eq!(
        finance::balance(&store, &cash, true).unwrap()["balance"],
        "49.85"
    );
    assert_eq!(
        finance::balance(&store, &bank, true).unwrap()["balance"],
        "30.10"
    );
    let id = income["id"].as_str().unwrap();
    finance::change(
        &mut store,
        &host,
        KEY,
        id,
        Change::Correct {
            base: id,
            value: "101.01",
        },
    )
    .unwrap();
    assert_eq!(
        finance::change(
            &mut store,
            &host,
            KEY,
            id,
            Change::Correct {
                base: id,
                value: "25"
            }
        ),
        Err("E_CONFLICT".into())
    );
    assert_eq!(
        finance::balance(&store, &cash, true).unwrap()["balance"],
        "50.86"
    );
    let page = finance::list(&store, &PageRequest::default(), true, |_| {
        panic!("no tag filter")
    })
    .unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 6);
    assert_eq!(page["nextCursor"], Value::Null);

    // A concurrent correction names the original version as its parent.
    // The balance uses the last agreed amount until both heads are reviewed.
    let first = finance::show(&store, id, true).unwrap()["agreedVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = format_id(&[77; 16]);
    let raw = operations::parse_id(id).unwrap();
    let mut saved = store.load(raw).unwrap().unwrap();
    let concurrent = json!({"parents":[id], "value":"80.00"}).to_string();
    saved
        .entry
        .append_module_values(&[(&other, &concurrent)])
        .unwrap();
    store
        .local_commit(&saved.entry, Some(saved.revision), &AMK, 1)
        .unwrap();
    assert_eq!(
        finance::balance(&store, &cash, true).unwrap()["balance"],
        "49.85"
    );
    assert_eq!(
        finance::change(
            &mut store,
            &host,
            KEY,
            id,
            Change::Resolve {
                heads: std::slice::from_ref(&first),
                choose: &first
            }
        ),
        Err("E_CONFLICT".into())
    );
    finance::change(
        &mut store,
        &host,
        KEY,
        id,
        Change::Resolve {
            // Finance accepts repeats when every distinct head was reviewed.
            heads: &[first.clone(), first, other.clone()],
            choose: &other,
        },
    )
    .unwrap();
    assert_eq!(
        finance::balance(&store, &cash, true).unwrap()["balance"],
        "29.85"
    );
}

#[test]
fn contact_resolution_requires_each_current_head_and_a_current_choice() {
    use operations::contacts::{self, Change};
    use privatale_core::documents::contacts::{Field, append};
    let fixture = Fixture::new();
    let mut store = fixture.local();
    let host = Fake::default();
    let contact = contacts::create(&mut store, &host, KEY, "2026-03-05", "Ada").unwrap();
    let id = contact["id"].as_str().unwrap();
    let raw = operations::parse_id(id).unwrap();
    let first = contact["fields"]["name"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let other = format_id(&[77; 16]);
    let mut saved = store.load(raw).unwrap().unwrap();
    append(
        &mut saved.entry,
        &other,
        Field::Name,
        "Adele",
        Default::default(),
    )
    .unwrap();
    store
        .local_commit(&saved.entry, Some(saved.revision), &AMK, 1)
        .unwrap();
    let revision = store.load(raw).unwrap().unwrap().revision;
    let both = vec![other.clone(), first.clone()];
    for (heads, choose) in [
        (vec![first.clone()], first.as_str()),
        (vec![first.clone(), first.clone()], &first),
        (both.clone(), "absent"),
    ] {
        assert_eq!(
            contacts::change(
                &mut store,
                &host,
                KEY,
                id,
                Change::Resolve {
                    field: Field::Name,
                    heads: &heads,
                    choose
                }
            ),
            Err(Code::CONFLICT)
        );
        assert_eq!(store.load(raw).unwrap().unwrap().revision, revision);
    }
    let chosen = contacts::change(
        &mut store,
        &host,
        KEY,
        id,
        Change::Resolve {
            field: Field::Name,
            heads: &both,
            choose: &other,
        },
    )
    .unwrap();
    assert_eq!(chosen["needsReview"], false);
    assert_eq!(
        chosen["fields"]["name"]
            .as_object()
            .unwrap()
            .values()
            .collect::<Vec<_>>(),
        vec![&json!("Adele")]
    );
}

#[test]
fn completed_module_release_reports_the_selected_module() {
    use operations::release::{Outcome, group};
    use privatale_core::native_store::{ReleaseRecovery, recover_module_release};
    let fixture = Fixture::new();
    let mut journal = fixture.account();
    let label = privatale_core::stream_v1::FINANCE;
    let stream = privatale_core::stream_v1::module_id(&AMK, &OWNER, label);
    let path = fixture.0.join(label);
    let raw = Store::create(&path, &DB_KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap();
    let mut module = SyncStore::for_stream(raw, stream).unwrap();
    module.set_sync_selected(false).unwrap();
    let files = privatale_core::sha256(&[]);
    assert!(
        module
            .mark_releasing(&DB_KEY, (0, 0), files, || Ok(true))
            .unwrap()
    );
    drop(module);
    let result = group(
        "selected",
        &[label.into()],
        |selected, execute, _| {
            assert_eq!(selected, label);
            assert!(execute);
            let ReleaseRecovery::Confirmed(proof) =
                recover_module_release(&path, &DB_KEY, OWNER, DEVICE, MARKER, stream, || {
                    Ok(Some(files))
                })
                .unwrap()
            else {
                panic!("release fence missing")
            };
            journal.record_release(&proof, 1, &[]).unwrap();
            fs::remove_dir_all(&path).unwrap();
            Outcome::after_cleanup(journal.finish_release_cleanup(&proof))
                .unwrap()
                .member()
        },
        |_| panic!("size not requested"),
    )
    .unwrap();
    assert_eq!(result, json!({"finance":{"status":"released"}}));
    assert!(
        journal
            .release_receipt(stream)
            .unwrap()
            .unwrap()
            .remaining_manifest
            .is_none()
    );
}

#[test]
fn catalogue_dependency_is_lazy() {
    use operations::tags;
    for (selected, local) in [(true, false), (false, true)] {
        assert!(tags::required(selected, local, || panic!("unexpected finance access")).unwrap());
    }
    assert_eq!(
        tags::required(false, false, || Err(Code::STORE)),
        Err(Code::STORE)
    );
    for selected in [true, false] {
        let needed = tags::required(false, false, || Ok(selected)).unwrap();
        assert_eq!(needed, selected);
        assert_eq!(
            tags::check_disable(needed),
            if selected {
                Err(Code::MODULE_REQUIRED)
            } else {
                Ok(())
            }
        );
    }
    assert!(tags::uses_catalogue("journal"));
    assert!(tags::uses_catalogue("finance"));
    assert!(!tags::uses_catalogue("contacts"));
}

#[test]
fn release_requires_a_committed_receipt() {
    use operations::release::Outcome;
    assert_eq!(Outcome::after_cleanup(Err(Code::STORE)), Err(Code::STORE));
    for outcome in [Outcome::Cancelled, Outcome::Unmarked] {
        assert_eq!(outcome.member(), Err("E_RELEASE_PENDING"));
    }
}

#[test]
fn module_lists_report_invalid_and_protected_entries_as_documented() {
    use operations::{contacts, finance};
    use privatale_core::documents::PrivacyFlag;
    let fixture = Fixture::new();
    let mut store = fixture.local();
    let host = Fake::default();
    let id = add(&mut store, &host, "2026-03-05", "", None);
    let query = PageRequest::default();
    let check = |store: &SyncStore, contact_error: Code, finance_error: Code| {
        let contract = include_str!("../../../docs/architecture/core-operations-v1.md");
        for (module, result, error) in [
            (
                "contacts",
                contacts::list(store, &query, true),
                contact_error,
            ),
            (
                "finance",
                finance::list(store, &query, true, |_| panic!("unexpected filter")),
                finance_error,
            ),
        ] {
            assert_eq!(result, Err(error));
            let prefix = format!("| `{module}` `{{\"List\":");
            let row = contract
                .lines()
                .find(|line| line.starts_with(&prefix))
                .unwrap();
            assert!(
                row.contains(error.as_str()),
                "{module} list omitted {error}"
            );
        }
    };
    check(&store, Code::DOCUMENT, Code::FINANCE);
    let mut saved = store
        .load(operations::parse_id(&id).unwrap())
        .unwrap()
        .unwrap();
    saved
        .entry
        .set_privacy(PrivacyFlag::EncryptedOnly, true)
        .unwrap();
    store
        .local_commit(&saved.entry, Some(saved.revision), &AMK, 1)
        .unwrap();
    check(&store, Code::ENCRYPTED_ONLY, Code::ENCRYPTED_ONLY);
}
