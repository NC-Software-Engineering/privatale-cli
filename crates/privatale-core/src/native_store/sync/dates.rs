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
//! Rebuildable journal calendar projection inside the encrypted database.
use super::*;
pub use crate::documents::dates::JournalDateKey;
use crate::documents::dates::order_key;

fn project_origin(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let origin = entry.import_origin().map_err(|_| Error::InvalidDocument)?;
    db.execute(
        "INSERT INTO journal_origins(id,instance,source) VALUES(?1,?2,?3)",
        params![
            entry.id().as_slice(),
            origin.as_ref().map(|o| &o.source_instance),
            origin.as_ref().map(|o| &o.source_id)
        ],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub enum OriginMatches {
    Missing,
    Existing(DocumentId),
    Duplicates(Vec<DocumentId>),
}

impl SyncStore {
    pub fn find_import_origin(
        &self,
        source_instance: &str,
        source_id: &str,
    ) -> Result<OriginMatches, Error> {
        let tx = self
            .store
            .db
            .unchecked_transaction()
            .map_err(|_| Error::Database)?;
        fence(&tx, self.store.owner, self.store.replica)?;
        if !has_table(&tx, "main", "journal_origins")? {
            tx.execute_batch("CREATE TABLE journal_origins(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
                instance TEXT, source TEXT) WITHOUT ROWID;
                CREATE INDEX journal_origins_lookup ON journal_origins(instance,source) WHERE instance IS NOT NULL;
                CREATE TRIGGER invalidate_origin AFTER UPDATE ON documents BEGIN
                    DELETE FROM journal_origins WHERE id=old.id; END;").map_err(|_| Error::Database)?;
        }
        visit_query(
            &tx,
            self.store.replica,
            self.store.budget,
            "SELECT id,epoch,snapshot FROM documents WHERE id NOT IN (SELECT doc FROM sync_retired) AND id NOT IN (SELECT id FROM journal_origins) ORDER BY id",
            project_origin,
        )?;
        let ids = tx.prepare("SELECT id FROM journal_origins WHERE instance=?1 AND source=?2 AND id NOT IN (SELECT doc FROM sync_retired) ORDER BY id")
            .map_err(|_| Error::Database)?.query_map(params![source_instance, source_id], |r| r.get(0))
            .map_err(|_| Error::Database)?.collect::<Result<Vec<DocumentId>,_>>().map_err(|_| Error::Database)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(match ids.as_slice() {
            [] => OriginMatches::Missing,
            [id] => OriginMatches::Existing(*id),
            _ => OriginMatches::Duplicates(ids),
        })
    }
}

fn date_key(entry: &Entry) -> Result<Option<JournalDateKey>, Error> {
    if entry.kind().map_err(|_| Error::InvalidDocument)? != "entry" {
        return Ok(None);
    }
    let raw = entry.entry_date().map_err(|_| Error::InvalidDocument)?;
    let created = entry
        .created_at()
        .parse()
        .map_err(|_| Error::InvalidDocument)?;
    order_key(&raw, created, entry.id())
        .map(Some)
        .map_err(|_| Error::InvalidDocument)
}

fn insert(db: &Connection, entry: &Entry) -> Result<(), Error> {
    if let Some((start, end, created, id)) = date_key(entry)? {
        db.execute("INSERT INTO journal_dates(id,start,end,created) VALUES(?1,?2,?3,?4)
                    ON CONFLICT(id) DO UPDATE SET start=excluded.start,end=excluded.end,created=excluded.created",
                   params![id.as_slice(),start,end,created.to_be_bytes().as_slice()]).map_err(|_|Error::Database)?;
    }
    Ok(())
}

pub(in crate::native_store) fn project_date(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let schema = schema_version(db, "main")?;
    if schema == i64::from(migration::CONTACTS_LAYOUT) {
        return project_contact_links(db, entry);
    }
    if schema >= 4 {
        insert(db, entry)?;
        if schema == 6 {
            queue_legacy_tags(db, entry)?;
        }
        if schema >= 5 {
            project_parent(db, entry)?;
        }
    }
    Ok(())
}

fn project_contact_links(db: &Connection, entry: &Entry) -> Result<(), Error> {
    let sql = if entry
        .has_legacy_contact_links()
        .map_err(|_| Error::InvalidDocument)?
    {
        "INSERT OR IGNORE INTO pending_contact_links VALUES(?1)"
    } else {
        "DELETE FROM pending_contact_links WHERE id=?1"
    };
    db.execute(sql, [entry.id().as_slice()])
        .map_err(|_| Error::Database)?;
    Ok(())
}

pub(super) fn build_contact_links(
    db: &Connection,
    replica: Replica,
    budget: Budget,
) -> Result<(), Error> {
    db.execute_batch("CREATE TABLE pending_contact_links(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE) WITHOUT ROWID;").map_err(|_|Error::Database)?;
    visit_entries(db, replica, budget, project_contact_links)
}

fn queue_legacy_tags(db: &Connection, entry: &Entry) -> Result<(), Error> {
    if entry.kind().map_err(|_| Error::InvalidDocument)? == "entry"
        && entry
            .tags()
            .map_err(|_| Error::InvalidDocument)?
            .keys()
            .any(|name| crate::documents::tags::name_key(name).is_ok())
    {
        db.execute(
            "INSERT OR IGNORE INTO pending_tag_names VALUES(?1)",
            [entry.id().as_slice()],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}

pub(super) fn build_pending_tags(
    db: &Connection,
    replica: Replica,
    budget: Budget,
) -> Result<(), Error> {
    db.execute_batch("CREATE TABLE pending_tag_names(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE) WITHOUT ROWID;").map_err(|_|Error::Database)?;
    visit_entries(db, replica, budget, queue_legacy_tags)
}

pub(super) fn build(db: &Connection, replica: Replica, budget: Budget) -> Result<(), Error> {
    db.execute_batch(
        "CREATE TABLE journal_dates(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
        start TEXT NOT NULL,end TEXT NOT NULL,created BLOB NOT NULL) WITHOUT ROWID;
        CREATE INDEX journal_date_order ON journal_dates(start,end,created,id);",
    )
    .map_err(|_| Error::Database)?;
    visit_entries(db, replica, budget, insert)
}

fn project_parent(db: &Connection, entry: &Entry) -> Result<(), Error> {
    if entry.kind().map_err(|_| Error::InvalidDocument)? == "entry" {
        let parent = entry.journal_parent().map_err(|_| Error::InvalidDocument)?;
        let deleted = entry.is_deleted().map_err(|_| Error::InvalidDocument)?;
        db.execute(
            "UPDATE journal_dates SET parent=?1, trashed=?2 WHERE id=?3",
            params![
                parent.as_ref().map(|id| id.as_slice()),
                deleted,
                entry.id().as_slice()
            ],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}

pub(super) fn build_parents(
    db: &Connection,
    replica: Replica,
    budget: Budget,
) -> Result<(), Error> {
    db.execute_batch("ALTER TABLE journal_dates ADD COLUMN parent BLOB CHECK(parent IS NULL OR length(parent)=16);
        ALTER TABLE journal_dates ADD COLUMN trashed INTEGER NOT NULL DEFAULT 0;
        CREATE INDEX journal_children ON journal_dates(parent,start,end,created,id);").map_err(|_| Error::Database)?;
    visit_entries(db, replica, budget, project_parent)
}

fn visit_entries(
    db: &Connection,
    replica: Replica,
    budget: Budget,
    project: fn(&Connection, &Entry) -> Result<(), Error>,
) -> Result<(), Error> {
    visit_query(
        db,
        replica,
        budget,
        "SELECT id,epoch,snapshot FROM documents ORDER BY id",
        project,
    )
}

fn visit_query(
    db: &Connection,
    replica: Replica,
    budget: Budget,
    query: &str,
    project: fn(&Connection, &Entry) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut statement = db.prepare(query).map_err(|_| Error::Database)?;
    let mut rows = statement.query([]).map_err(|_| Error::Database)?;
    while let Some(row) = rows.next().map_err(|_| Error::Database)? {
        let packet = Packet {
            doc_id: row.get(0).map_err(|_| Error::InvalidIdentity)?,
            epoch: number(row.get(1).map_err(|_| Error::InvalidSchema)?)?,
            bytes: row.get(2).map_err(|_| Error::Database)?,
        };
        let entry =
            Entry::from_snapshot(&packet, replica, budget).map_err(|_| Error::InvalidDocument)?;
        project(db, &entry)?;
    }
    Ok(())
}

impl SyncStore {
    pub fn journal_node(
        &self,
        id: DocumentId,
    ) -> Result<Option<crate::documents::tree::Node>, Error> {
        use crate::documents::tree::Node;
        if (5..=6).contains(&schema_version(&self.store.db, "main")?) {
            return self
                .store
                .db
                .query_row(
                    "SELECT parent,trashed FROM journal_dates WHERE id=?1",
                    [id.as_slice()],
                    |r| {
                        Ok(Node {
                            parent: r.get(0)?,
                            deleted: r.get(1)?,
                        })
                    },
                )
                .optional()
                .map_err(|_| Error::Database);
        }
        let Some(saved) = self.load(id)? else {
            return Ok(None);
        };
        if saved.entry.kind().map_err(|_| Error::InvalidDocument)? != "entry" {
            return Ok(None);
        }
        Ok(Some(Node {
            parent: saved
                .entry
                .journal_parent()
                .map_err(|_| Error::InvalidDocument)?,
            deleted: saved
                .entry
                .is_deleted()
                .map_err(|_| Error::InvalidDocument)?,
        }))
    }

    pub fn journal_date_page(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy_order: bool,
    ) -> Result<Vec<JournalDateKey>, Error> {
        self.journal_date_page_filtered(after, since, until, undated, legacy_order, None)
    }

    pub fn journal_date_page_filtered(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy_order: bool,
        parent: Option<DocumentId>,
    ) -> Result<Vec<JournalDateKey>, Error> {
        if !has_table(&self.store.db, "main", "journal_dates")?
            || (parent.is_some() && schema_version(&self.store.db, "main")? < 5)
        {
            // Read-only unlock may precede the migration. Keep only a page in memory.
            let mut selected = BTreeSet::new();
            let mut id = None;
            loop {
                let batch = self.document_page(id)?;
                let Some(last) = batch.last().copied() else {
                    break;
                };
                id = Some(last);
                for id in batch {
                    if let Some(saved) = self.load(id)?
                        && (parent.is_none()
                            || saved
                                .entry
                                .journal_parent()
                                .map_err(|_| Error::InvalidDocument)?
                                == parent)
                        && let Some(mut key) = date_key(&saved.entry)?
                        && (!legacy_order || key.0 == key.1 && key.0 != "~")
                        && undated.is_none_or(|u| u == (key.0 == "~"))
                        && since.is_none_or(|d| key.0 != "~" && key.1.as_str() >= d)
                        && until.is_none_or(|d| key.0.as_str() <= d)
                    {
                        if legacy_order {
                            key.2 = 0;
                        }
                        if after.is_some_and(|k| &key <= k) {
                            continue;
                        }
                        selected.insert(key);
                        if selected.len() > 64 {
                            selected.pop_last();
                        }
                    }
                }
            }
            return Ok(selected.into_iter().collect());
        }
        let first = (String::new(), String::new(), 0, [0; 16]);
        let (start, end, created, id) = after.unwrap_or(&first);
        let sql = if legacy_order {
            "SELECT start,end,X'0000000000000000',id FROM journal_dates
             WHERE start=end AND start!='~' AND (start,id)>(?1,?4)
             AND (?5 IS NULL OR end>=?5) AND (?6 IS NULL OR start<=?6) AND coalesce(?7,0)=0
             ORDER BY start,id LIMIT 64"
        } else {
            "SELECT start,end,created,id FROM journal_dates
             WHERE (start,end,created,id)>(?1,?2,?3,?4) AND (?5 IS NULL OR (start!='~' AND end>=?5))
             AND (?6 IS NULL OR start<=?6) AND (?7 IS NULL OR (start='~')=?7)
             ORDER BY start,end,created,id LIMIT 64"
        };
        let sql = if parent.is_some() {
            sql.replace("WHERE ", "WHERE parent=?8 AND ")
        } else {
            sql.replace("WHERE ", "WHERE ?8 IS NULL AND ")
        };
        let mut stmt = self.store.db.prepare(&sql).map_err(|_| Error::Database)?;
        stmt.query_map(
            params![
                start,
                end,
                created.to_be_bytes().as_slice(),
                id.as_slice(),
                since,
                until,
                undated,
                parent.as_ref().map(|id| id.as_slice())
            ],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    u64::from_be_bytes(r.get(2)?),
                    r.get(3)?,
                ))
            },
        )
        .map_err(|_| Error::Database)?
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Database)
    }
}
