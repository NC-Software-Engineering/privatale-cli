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
    if schema_version(db, "main")? == 4 {
        insert(db, entry)?;
    }
    Ok(())
}

pub(super) fn build(db: &Connection, replica: Replica, budget: Budget) -> Result<(), Error> {
    db.execute_batch(
        "CREATE TABLE journal_dates(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
        start TEXT NOT NULL,end TEXT NOT NULL,created BLOB NOT NULL) WITHOUT ROWID;
        CREATE INDEX journal_date_order ON journal_dates(start,end,created,id);",
    )
    .map_err(|_| Error::Database)?;
    let mut statement = db
        .prepare("SELECT id,epoch,snapshot FROM documents ORDER BY id")
        .map_err(|_| Error::Database)?;
    let mut rows = statement.query([]).map_err(|_| Error::Database)?;
    while let Some(row) = rows.next().map_err(|_| Error::Database)? {
        let packet = Packet {
            doc_id: row.get(0).map_err(|_| Error::InvalidIdentity)?,
            epoch: number(row.get(1).map_err(|_| Error::InvalidSchema)?)?,
            bytes: row.get(2).map_err(|_| Error::Database)?,
        };
        let entry =
            Entry::from_snapshot(&packet, replica, budget).map_err(|_| Error::InvalidDocument)?;
        insert(db, &entry)?;
    }
    Ok(())
}

impl SyncStore {
    pub fn journal_date_page(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy_order: bool,
    ) -> Result<Vec<JournalDateKey>, Error> {
        if !has_table(&self.store.db, "main", "journal_dates")? {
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
        let mut stmt = self.store.db.prepare(sql).map_err(|_| Error::Database)?;
        stmt.query_map(
            params![
                start,
                end,
                created.to_be_bytes().as_slice(),
                id.as_slice(),
                since,
                until,
                undated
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
