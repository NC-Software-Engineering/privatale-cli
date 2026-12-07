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
    documents::{Budget, DocumentId},
    native_store::{Store, SyncStore},
    operations::{
        self, Code, Host, Key, format_id,
        journal::{self, Forgotten, List, PageRequest, ReviewAction, Saved},
    },
    references::TargetState,
};
use serde_json::{Value, json};
use std::{cell::Cell, fs, os::unix::fs::DirBuilderExt, path::PathBuf};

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
            return Err("E_ENTROPY".into());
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
    fn note_purge(&mut self, id: DocumentId, blobs: &[[u8; 16]]) -> operations::Result<()> {
        if self.fail {
            return Err("E_MEDIA".into());
        }
        self.noted.push((id, blobs.len()));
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

#[test]
fn a_review_decision_names_the_review_it_was_made_about() {
    let f = Fixture::new();
    let mut store = f.account();
    let host = Fake::default();
    let id = add(&mut store, &host, "2026-03-05", "text", None);
    let at = revision(&store, &id);
    let unreachable =
        |_: &mut SyncStore, _, _, _| -> operations::Result<_> { panic!("nothing to resolve") };

    assert_eq!(
        journal::resolve_review(
            &mut store,
            &host,
            "x",
            at,
            Some(1),
            "keep-copy",
            unreachable
        )
        .err(),
        Some(Code::ID)
    );
    assert_eq!(
        journal::resolve_review(&mut store, &host, &id, at, Some(1), "keep", unreachable).err(),
        Some(Code::PROTOCOL)
    );
    // No review waits for this record, so no decision applies to it.
    assert_eq!(
        journal::resolve_review(
            &mut store,
            &host,
            &id,
            at,
            Some(1),
            "keep-copy",
            unreachable
        )
        .err(),
        Some(Code::STALE_REVISION)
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
