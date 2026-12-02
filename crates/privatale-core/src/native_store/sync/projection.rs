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
//! Rebuildable indexes share a version registry inside the encrypted store.
use super::*;

pub(super) struct Projection {
    pub name: &'static str,
    pub version: i64,
    pub objects: &'static [&'static str],
    pub drop_sql: &'static str,
    pub create_sql: &'static str,
    pub pending_sql: &'static str,
    pub populate: fn(&SyncStore, &Connection, DocumentId) -> Result<(), Error>,
}

impl Projection {
    pub fn matches(&self, db: &Connection) -> Result<bool, Error> {
        if !has_table(db, "main", "derived_versions")? {
            return Ok(false);
        }
        let version: Option<i64> = db
            .query_row(
                "SELECT version FROM derived_versions WHERE name=?1",
                [self.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| Error::Database)?;
        if version != Some(self.version) {
            return Ok(false);
        }
        for name in self.objects {
            let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name=?1 AND type IN ('table','trigger','index'))",[name],|r|r.get(0)).map_err(|_|Error::Database)?;
            if !exists {
                return Ok(false);
            }
        }
        if self.name == SEARCH.name {
            return db.query_row("SELECT EXISTS(SELECT 1 FROM journal_fts_config WHERE k='secure-delete' AND v=1)",[],|r|r.get(0)).map_err(|_|Error::Database);
        }
        Ok(true)
    }
}

impl SyncStore {
    pub(super) fn projection(
        &self,
        index: &Projection,
    ) -> Result<rusqlite::Transaction<'_>, Error> {
        let mut force = index.name == SEARCH.name && self.rebuild_search.get();
        loop {
            let tx = self
                .store
                .db
                .unchecked_transaction()
                .map_err(|_| Error::Database)?;
            fence(&tx, self.store.owner, self.store.replica)?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS derived_versions(name TEXT PRIMARY KEY, version INTEGER NOT NULL, ready INTEGER NOT NULL) WITHOUT ROWID").map_err(|_|Error::Database)?;
            if force || !index.matches(&tx)? {
                tx.execute_batch(index.drop_sql)
                    .map_err(|_| Error::Database)?;
                tx.execute_batch(index.create_sql)
                    .map_err(|_| Error::Database)?;
                tx.execute(
                    "INSERT OR REPLACE INTO derived_versions VALUES(?1,?2,0)",
                    params![index.name, index.version],
                )
                .map_err(|_| Error::Database)?;
            }
            let ids = tx
                .prepare(index.pending_sql)
                .map_err(|_| Error::Database)?
                .query_map([], |r| r.get(0))
                .map_err(|_| Error::Database)?
                .collect::<Result<Vec<DocumentId>, _>>()
                .map_err(|_| Error::Database)?;
            if ids.is_empty() {
                tx.execute(
                    "UPDATE derived_versions SET ready=1 WHERE name=?1 AND ready=0",
                    [index.name],
                )
                .map_err(|_| Error::Database)?;
                if force {
                    self.rebuild_search.set(false);
                }
                return Ok(tx);
            }
            tx.execute(
                "UPDATE derived_versions SET ready=0 WHERE name=?1 AND ready<>0",
                [index.name],
            )
            .map_err(|_| Error::Database)?;
            for id in ids {
                (index.populate)(self, &tx, id)?;
            }
            tx.commit().map_err(|_| Error::Database)?;
            if force {
                self.rebuild_search.set(false);
                force = false;
            }
        }
    }
}

pub(super) const SEARCH:Projection=Projection{
    name:"journal-search",version:1,objects:&["journal_search_ids","journal_fts","journal_fts_config","invalidate_search_update","invalidate_search_delete"],
    drop_sql:"DROP TRIGGER IF EXISTS invalidate_search_update; DROP TRIGGER IF EXISTS invalidate_search_delete;
              DROP TABLE IF EXISTS journal_fts; DROP TABLE IF EXISTS journal_search_ids;",
    create_sql:"CREATE TABLE IF NOT EXISTS journal_search_ids(search_id INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, first_day TEXT, last_day TEXT);
            CREATE VIRTUAL TABLE IF NOT EXISTS journal_fts USING fts5(body);
            CREATE TRIGGER IF NOT EXISTS invalidate_search_update AFTER UPDATE ON documents BEGIN
                DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                DELETE FROM journal_search_ids WHERE id=old.id;
            END;
            CREATE TRIGGER IF NOT EXISTS invalidate_search_delete AFTER DELETE ON documents BEGIN
                DELETE FROM journal_fts WHERE rowid=(SELECT rowid FROM journal_search_ids WHERE id=old.id);
                DELETE FROM journal_search_ids WHERE id=old.id;
            END; INSERT INTO journal_fts(journal_fts,rank) VALUES('secure-delete',1);",
    pending_sql:"SELECT id FROM documents WHERE id NOT IN (SELECT id FROM journal_search_ids) AND id NOT IN (SELECT doc FROM sync_retired) ORDER BY id LIMIT 64",
    populate:project_search,
};

fn project_search(store: &SyncStore, tx: &Connection, id: DocumentId) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO journal_search_ids(id) VALUES(?1)",
        [id.as_slice()],
    )
    .map_err(|_| Error::Database)?;
    let rowid = tx.last_insert_rowid();
    if let Some(saved) = store.load(id)?
        && saved.entry.kind().map_err(|_| Error::InvalidDocument)? == "entry"
        && !saved
            .entry
            .is_deleted()
            .map_err(|_| Error::InvalidDocument)?
        && !saved
            .entry
            .privacy()
            .map_err(|_| Error::InvalidDocument)?
            .encrypted_only
    {
        let date = saved
            .entry
            .entry_date()
            .map_err(|_| Error::InvalidDocument)?;
        let (first, last, _, _) =
            crate::documents::dates::order_key(&date, 0, id).map_err(|_| Error::InvalidDocument)?;
        tx.execute(
            "UPDATE journal_search_ids SET first_day=?1,last_day=?2 WHERE search_id=?3",
            params![first, last, rowid],
        )
        .map_err(|_| Error::Database)?;
        tx.execute(
            "INSERT INTO journal_fts(rowid,body) VALUES(?1,?2)",
            params![rowid, saved.entry.markdown()],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}
