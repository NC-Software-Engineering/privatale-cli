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
#![cfg(all(target_os = "linux", feature = "native-store"))]

use privatale_core::{
    documents::{
        Budget,
        front_matter::{self, Fields, Node},
        tags::{Catalog, Tag},
    },
    native_store::{
        AccessGrant, AccessTool, OriginMatches, Store, SyncStore, migration_backup_version,
    },
    references::{Document, TargetState},
    stream_v1::{self, CONTACTS, FINANCE, JOURNAL, TAGS},
};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

const KEY: [u8; 32] = [17; 32];
const OWNER: [u8; 16] = [42; 16];
const DEVICE: [u8; 16] = [43; 16];
const MARKER: [u8; 32] = [44; 32];
const BUDGET: Budget = Budget {
    encoded_bytes: 1 << 20,
    text_bytes: 1 << 18,
};
fn id(n: u128) -> [u8; 16] {
    n.to_be_bytes()
}
fn file(path: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/storage-v1")
            .join(path),
    )
    .unwrap()
}
fn snapshot(name: &str) -> Vec<u8> {
    let s = file(&format!("snapshots/{name}.hex"));
    let (pairs, remainder) = s.trim_end().as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "incomplete snapshot hex byte");
    pairs
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn fixtures(label: &str) -> &'static [(u128, &'static str)] {
    match label {
        JOURNAL => &[(1, "undated"), (2, "period-child"), (3, "trashed")],
        CONTACTS => &[(6, "contact"), (7, "contact-target")],
        TAGS => &[(5, "tag")],
        FINANCE => &[(8, "finance-account")],
        _ => unreachable!(),
    }
}

struct Pair(PathBuf);
impl Drop for Pair {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl Pair {
    fn db(&self) -> Connection {
        let db = Connection::open(self.0.join("state.db")).unwrap();
        db.pragma_update(None, "key", format!("x'{}'", "11".repeat(32)))
            .unwrap();
        db.execute(
            "ATTACH DATABASE ? AS mailbox KEY ''",
            [self.0.join("mailbox.db").to_str().unwrap()],
        )
        .unwrap();
        db
    }
    fn new(label: &str, version: u32) -> Self {
        let path = std::env::temp_dir().join(format!(
            "privatale-storage-{}-{label}-{version}",
            getrandom::u64().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let pair = Self(path);
        for name in ["state.db", "mailbox.db"] {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(pair.0.join(name))
                .unwrap();
        }
        let db = pair.db();
        db.execute_batch(&file("schemas/1.sql")).unwrap();
        db.execute(
            "INSERT INTO identity VALUES(1,?1,?2,?3,?4,?5,zeroblob(8))",
            params![OWNER, DEVICE, MARKER, 77u64.to_be_bytes(), id(11)],
        )
        .unwrap();
        db.execute(
            "INSERT INTO mailbox.identity VALUES(1,?1,?2)",
            params![OWNER, id(11)],
        )
        .unwrap();
        db.execute_batch("INSERT INTO sync_control VALUES(1,1,zeroblob(8),NULL); INSERT INTO mailbox.transport VALUES(1,zeroblob(8));").unwrap();
        if label != JOURNAL {
            db.execute_batch("CREATE TABLE module_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),stream BLOB NOT NULL)").unwrap();
            db.execute(
                "INSERT INTO module_binding VALUES(1,?)",
                [stream_v1::module_id(&KEY, &OWNER, label)],
            )
            .unwrap();
        }
        for &(n, name) in fixtures(label) {
            db.execute(
                "INSERT INTO documents VALUES(?1,?2,?3,?2)",
                params![id(n), 1u64.to_be_bytes(), snapshot(name)],
            )
            .unwrap();
        }
        if label == JOURNAL {
            db.execute("INSERT INTO sync_retired VALUES(?)", [id(4)])
                .unwrap();
        }
        for step in 2..=version {
            // Contacts branch to layout 7 from layout 2; the journal reaches layout 8 from layout 6.
            if (version == 7 && (3..=6).contains(&step)) || (version == 8 && step == 7) {
                continue;
            }
            db.execute_batch(&file(&format!("schemas/{step}.sql")))
                .unwrap();
            if step == 4 && label == JOURNAL {
                for (n, start, end) in [
                    (1, "~", "~"),
                    (2, "2024-02-01", "2024-03-01"),
                    (3, "~", "~"),
                ] {
                    db.execute(
                        "INSERT INTO journal_dates VALUES(?,?,?,?)",
                        params![id(n), start, end, 17u64.to_be_bytes()],
                    )
                    .unwrap();
                }
            }
            if step == 4 && label == FINANCE {
                db.execute(
                    "INSERT INTO journal_dates VALUES(?,'2024-01-03','2024-01-03',?)",
                    params![id(8), 17u64.to_be_bytes()],
                )
                .unwrap();
            }
            if step == 5 && label == JOURNAL {
                db.execute(
                    "UPDATE journal_dates SET parent=? WHERE id=?",
                    params![id(1), id(2)],
                )
                .unwrap();
                db.execute("UPDATE journal_dates SET trashed=1 WHERE id=?", [id(3)])
                    .unwrap();
            }
        }
        pair
    }
    fn open(&self, label: &str) -> SyncStore {
        let raw = Store::open(&self.0, &KEY, OWNER, DEVICE, MARKER, BUDGET).unwrap();
        if label == JOURNAL {
            SyncStore::new(raw)
        } else {
            SyncStore::for_stream(raw, stream_v1::module_id(&KEY, &OWNER, label))
        }
        .unwrap()
    }
    fn assert_bytes(&self, label: &str, v: u32) {
        let db = self.db();
        for schema in ["main", "mailbox"] {
            assert_eq!(
                db.pragma_query_value(Some(schema), "user_version", |r| r.get::<_, u32>(0))
                    .unwrap(),
                v
            );
        }
        let mut statement = db
            .prepare("SELECT id, snapshot FROM documents ORDER BY id")
            .unwrap();
        let actual: Vec<_> = statement
            .query_map([], |r| {
                Ok((r.get::<_, [u8; 16]>(0)?, r.get::<_, Vec<u8>>(1)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            actual,
            fixtures(label)
                .iter()
                .map(|&(n, name)| (id(n), snapshot(name)))
                .collect::<Vec<_>>()
        );
    }
}

fn node(raw: &Value) -> Node {
    match raw[0].as_str().unwrap() {
        "plain" => Node::Plain(raw[1].as_str().unwrap().into()),
        "quoted" => Node::Quoted(raw[1].as_str().unwrap().into()),
        "seq" => Node::Sequence(raw[1].as_array().unwrap().iter().map(node).collect()),
        _ => panic!("invalid fixture node"),
    }
}
fn tree(raw: &Value) -> Vec<(String, Node)> {
    raw.as_array()
        .unwrap()
        .iter()
        .map(|v| (v[0].as_str().unwrap().into(), node(&v[1])))
        .collect()
}
fn journal(store: &SyncStore, catalog: &Catalog) {
    let e = store.load(id(2)).unwrap().unwrap().entry;
    assert_eq!(e.copy_origin().unwrap(), Some((id(1), 9)));
    assert_eq!(e.import_origin().unwrap().unwrap().imported_from, "fixture");
    let undated = store.load(id(1)).unwrap().unwrap().entry;
    assert_eq!(undated.entry_date().unwrap(), "");
    let mut typed = undated.metadata_fields().unwrap();
    let future = typed.remove("future").unwrap();
    assert_eq!(typed, e.metadata_fields().unwrap());
    assert_eq!((&*future.kind, &*future.value), ("x-fixture", "opaque:007"));
    let trash = store.load(id(3)).unwrap().unwrap().entry;
    let undated_vector: Value = serde_json::from_str(&file("front-matter/undated.json")).unwrap();
    let trash_fields = Fields {
        id: Some(trash.id()),
        date: Some(trash.entry_date().unwrap()).filter(|date| !date.is_empty()),
        meta: trash.metadata_fields().unwrap(),
        ..Fields::default()
    };
    assert_eq!(
        json!({"id":format!("{:032x}",u128::from_be_bytes(trash.id()))}),
        undated_vector["fields"]
    );
    assert_eq!(
        front_matter::from_tree(&tree(&undated_vector["input"]), catalog).unwrap(),
        trash_fields
    );
    assert_eq!(
        front_matter::to_tree(&trash_fields).unwrap(),
        tree(&undated_vector["output"])
    );
    assert_eq!(
        store.journal_node(id(2)).unwrap().unwrap().parent,
        Some(id(1))
    );
    assert!(store.journal_node(id(3)).unwrap().unwrap().deleted);
    let targets = e.outgoing_links().unwrap();
    for (n, state) in [(3, TargetState::Trashed), (4, TargetState::Purged)] {
        let target = Document::new(JOURNAL, id(n)).unwrap();
        assert!(targets.contains(&target));
        assert_eq!(store.reference_state(id(n)).unwrap(), state);
        assert_eq!(store.backlinks(target, false).unwrap()[0].id, id(2));
    }
    assert_eq!(
        store.find_import_origin("book", "page").unwrap(),
        OriginMatches::Existing(id(2))
    );
    assert_eq!(store.search_journal("needle").unwrap(), [id(2)]);
    let fields = Fields {
        id: Some(e.id()),
        date: Some(e.entry_date().unwrap()),
        parent: e.journal_parent().unwrap(),
        tags: e
            .tag_references()
            .unwrap()
            .into_iter()
            .filter(|(_, (_, present))| *present)
            .map(|(id, _)| catalog.tags[&id].name.clone())
            .collect(),
        meta: e.metadata_fields().unwrap(),
    };
    let vector: Value = serde_json::from_str(&file("front-matter/period-child.json")).unwrap();
    let expected = &vector["fields"];
    let describe_id = |id: [u8; 16]| format!("{:032x}", u128::from_be_bytes(id));
    let meta: serde_json::Map<_, _> = fields
        .meta
        .iter()
        .map(|(k, v)| (k.clone(), json!([v.kind, v.value])))
        .collect();
    assert_eq!(
        json!({"id":fields.id.map(describe_id),"date":fields.date,"tags":fields.tags,
        "parent":fields.parent.map(|id|Document::new(JOURNAL,id).unwrap().markdown()),"meta":meta}),
        *expected
    );
    assert_eq!(
        front_matter::from_tree(&tree(&vector["input"]), catalog).unwrap(),
        fields
    );
    assert_eq!(
        front_matter::to_tree(&fields).unwrap(),
        tree(&vector["output"])
    );
}
#[test]
fn journal_layouts_preserve_documents_and_rebuild_indexes() {
    let tags = Pair::new(TAGS, 1);
    let tag = tags.open(TAGS).load(id(5)).unwrap().unwrap().entry;
    let catalog = Catalog::new([(tag.id(), Tag::read(&tag).unwrap())].into()).unwrap();
    for v in 1..=6 {
        let pair = Pair::new(JOURNAL, v);
        pair.assert_bytes(JOURNAL, v);
        let mut store = pair.open(JOURNAL);
        journal(&store, &catalog);
        store.migrate_journal(&KEY, &KEY).unwrap();
        drop(store);
        pair.assert_bytes(JOURNAL, 8);
        assert_eq!(migration_backup_version(&pair.0).unwrap(), Some(v));
        journal(&pair.open(JOURNAL), &catalog);
        pair.db()
            .execute_batch(
                "DROP TABLE journal_fts; DROP TABLE journal_search_ids; DROP TABLE journal_origins;
            DROP TABLE backlink_targets; DROP TABLE backlink_sources; DROP TABLE derived_versions;",
            )
            .unwrap();
        journal(&pair.open(JOURNAL), &catalog);
        pair.assert_bytes(JOURNAL, 8);
        assert_eq!(
            pair.db()
                .query_row(
                    "SELECT count(*) FROM derived_versions WHERE ready=1",
                    [],
                    |r| r.get::<_, u32>(0)
                )
                .unwrap(),
            3
        );
    }
}
/// Every table, index and trigger of the pair, without the spacing of its SQL text.
fn schema(pair: &Pair) -> Vec<(String, String, String)> {
    let db = pair.db();
    let mut objects = Vec::new();
    for database in ["main", "mailbox"] {
        let mut statement = db
            .prepare(&format!(
                "SELECT name, sql FROM {database}.sqlite_master WHERE sql IS NOT NULL ORDER BY name"
            ))
            .unwrap();
        let rows = statement
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .unwrap();
        for row in rows {
            let (name, sql) = row.unwrap();
            let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
            objects.push((database.to_owned(), name, sql));
        }
    }
    objects
}

#[test]
fn journal_layout_8_fixture_is_the_current_layout() {
    let tags = Pair::new(TAGS, 1);
    let tag = tags.open(TAGS).load(id(5)).unwrap().unwrap().entry;
    let catalog = Catalog::new([(tag.id(), Tag::read(&tag).unwrap())].into()).unwrap();

    // The frozen layout opens as it is: nothing migrates and no copy is taken.
    let frozen = Pair::new(JOURNAL, 8);
    frozen.assert_bytes(JOURNAL, 8);
    let mut store = frozen.open(JOURNAL);
    journal(&store, &catalog);
    store.migrate_journal(&KEY, &KEY).unwrap();
    store
        .create_grant(&AccessGrant {
            id: "fixture".into(),
            module: JOURNAL.into(),
            tag: None,
            since: None,
            until: None,
            expires: 100,
            tools: AccessTool::Read.bit(),
            revoked: false,
        })
        .unwrap();
    let grant = store.access_grant("fixture").unwrap().unwrap();
    assert!(grant.permits(AccessTool::Read, 99));
    assert!(store.revoke_grant("fixture").unwrap());
    drop(store);
    frozen.assert_bytes(JOURNAL, 8);
    assert_eq!(migration_backup_version(&frozen.0).unwrap(), None);

    // The layout this code builds from layout 6 has the same tables and indexes.
    let migrated = Pair::new(JOURNAL, 6);
    let mut store = migrated.open(JOURNAL);
    journal(&store, &catalog);
    store.migrate_journal(&KEY, &KEY).unwrap();
    drop(store);
    migrated.assert_bytes(JOURNAL, 8);
    assert_eq!(migration_backup_version(&migrated.0).unwrap(), Some(6));
    assert_eq!(schema(&frozen), schema(&migrated));
}

#[test]
fn module_layouts_preserve_bound_streams_and_contact_references() {
    for (label, versions, end) in [
        (CONTACTS, &[1, 2, 7][..], 7),
        (FINANCE, &[1, 2, 3, 4, 5, 6][..], 6),
    ] {
        for &v in versions {
            let pair = Pair::new(label, v);
            let mut store = pair.open(label);
            pair.assert_bytes(label, v);
            let check = |s: &SyncStore| {
                if label == CONTACTS {
                    let target = Document::new(CONTACTS, id(7)).unwrap();
                    assert!(
                        s.load(id(6))
                            .unwrap()
                            .unwrap()
                            .entry
                            .outgoing_links()
                            .unwrap()
                            .contains(&target)
                    );
                    assert_eq!(
                        s.backlinks_in(CONTACTS, target, false).unwrap()[0].id,
                        id(6)
                    );
                } else {
                    let account = s.load(id(8)).unwrap().unwrap().entry;
                    let values = account.module_values().unwrap();
                    let record = privatale_core::documents::finance::Record::read(
                        &format!("{:032x}", 8),
                        values,
                    )
                    .unwrap();
                    assert!(
                        matches!(record.header,privatale_core::documents::finance::Header::Account{unit} if unit.currency=="EUR" && unit.scale==2)
                    );
                }
            };
            check(&store);
            if label == CONTACTS {
                store.migrate_contacts(&KEY, &KEY)
            } else {
                store.migrate_finance_tags(&KEY, &KEY)
            }
            .unwrap();
            drop(store);
            check(&pair.open(label));
            if label == CONTACTS {
                pair.db().execute_batch("DROP TABLE backlink_targets; DROP TABLE backlink_sources; DROP TABLE derived_versions;").unwrap();
                check(&pair.open(label));
            }
            pair.assert_bytes(label, end);
        }
    }
}

#[test]
fn tags_layout_advances_on_first_deferred_delivery() {
    use privatale_core::{
        native_store::{ApplyResult, Delivery, EncryptedItem, MailboxTransport},
        sync_item_v1::{self, Kind},
    };
    let pair = Pair::new(TAGS, 1);
    pair.assert_bytes(TAGS, 1);
    let mut store = pair.open(TAGS);
    let mut tag = store.load(id(5)).unwrap().unwrap().entry;
    tag.splice(0, 0, "a").unwrap();
    let version = tag.version();
    tag.splice(1, 0, "b").unwrap();
    let missing_dependency = tag.changes_since(&version).unwrap();
    let context = sync_item_v1::Context {
        owner_id: OWNER,
        doc_id: id(5),
        item_id: id(101),
        device_id: DEVICE,
        key_version: 1,
        epoch: 1,
        kind: Kind::Change,
        covers_up_to_seq: None,
    };
    let mut body = b"PTT1\x00\x05\x00\x01\x00\x01".to_vec();
    body.extend(missing_dependency.bytes);
    let key = stream_v1::item_base(&KEY, &OWNER, &store.stream_id());
    let ciphertext = sync_item_v1::seal(&key, &context, &body).unwrap();
    MailboxTransport::open(&pair.0, OWNER)
        .unwrap()
        .receive(&Delivery {
            seq: 1,
            item: EncryptedItem {
                context,
                ciphertext,
            },
        })
        .unwrap();
    assert_eq!(store.apply_next(&KEY, 1).unwrap(), ApplyResult::Waiting(1));
    drop(store);
    pair.assert_bytes(TAGS, 2);
    let store = pair.open(TAGS);
    assert_eq!(store.waiting_items().unwrap(), 1);
    assert_eq!(
        Tag::read(&store.load(id(5)).unwrap().unwrap().entry)
            .unwrap()
            .name,
        "work"
    );
}

#[test]
fn optional_store_schema_opens_alongside_the_base_tables() {
    let pair = Pair::new(JOURNAL, 6);
    pair.db()
        .execute_batch(&file("schemas/optional.sql"))
        .unwrap();
    pair.assert_bytes(JOURNAL, 6);
}
