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
//! Local reverse lookup. The index contains only identifiers.
use super::*;
use crate::references::{Document, TargetState};

#[derive(Debug, Eq, PartialEq)]
pub struct Backlink {
    pub id: DocumentId,
    /// Encrypted-only sources disclose their identifier alone.
    pub state: Option<TargetState>,
}

const LINKS:Projection=Projection{
    name:"backlinks", version:1,
    objects:&["backlink_sources","backlink_targets","backlink_by_target","invalidate_backlinks"],
    drop_sql:"DROP TRIGGER IF EXISTS invalidate_backlinks; DROP TABLE IF EXISTS backlink_targets; DROP TABLE IF EXISTS backlink_sources;",
    create_sql:"CREATE TABLE backlink_sources(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE) WITHOUT ROWID;
        CREATE TABLE backlink_targets(source BLOB NOT NULL REFERENCES backlink_sources(id) ON DELETE CASCADE,
            module TEXT NOT NULL,target BLOB NOT NULL, PRIMARY KEY(source,module,target)) WITHOUT ROWID;
        CREATE INDEX backlink_by_target ON backlink_targets(module,target);
        CREATE TRIGGER invalidate_backlinks AFTER UPDATE ON documents BEGIN DELETE FROM backlink_sources WHERE id=old.id; END;",
    pending_sql:"SELECT id FROM documents WHERE id NOT IN (SELECT doc FROM sync_retired) AND id NOT IN (SELECT id FROM backlink_sources) ORDER BY id LIMIT 64",
    populate:project,
};

fn project(store: &SyncStore, db: &Connection, id: DocumentId) -> Result<(), Error> {
    let saved = store.load(id)?.ok_or(Error::InvalidDocument)?;
    db.execute("INSERT INTO backlink_sources VALUES(?1)", [id])
        .map_err(|_| Error::Database)?;
    for target in saved
        .entry
        .outgoing_links()
        .map_err(|_| Error::InvalidDocument)?
    {
        db.execute(
            "INSERT INTO backlink_targets VALUES(?1,?2,?3)",
            params![id, target.module(), target.id()],
        )
        .map_err(|_| Error::Database)?;
    }
    Ok(())
}

impl SyncStore {
    pub fn backlinks(&self, target: Document, include_trash: bool) -> Result<Vec<Backlink>, Error> {
        let readonly = self
            .store
            .db
            .is_readonly("main")
            .map_err(|_| Error::Database)?;
        let tx = if readonly {
            self.store
                .db
                .unchecked_transaction()
                .map_err(|_| Error::Database)?
        } else {
            self.projection(&LINKS)?
        };
        let sql = if readonly {
            "SELECT id FROM documents WHERE id NOT IN (SELECT doc FROM sync_retired) ORDER BY id"
        } else {
            "SELECT source FROM backlink_targets WHERE module=?1 AND target=?2 AND source NOT IN (SELECT doc FROM sync_retired) ORDER BY source"
        };
        let mut statement = tx.prepare(sql).map_err(|_| Error::Database)?;
        let mut rows = if readonly {
            statement.query([])
        } else {
            statement.query(params![target.module(), target.id()])
        }
        .map_err(|_| Error::Database)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(|_| Error::Database)? {
            let id = row.get(0).map_err(|_| Error::Database)?;
            let entry = self.load(id)?.ok_or(Error::InvalidDocument)?.entry;
            let deleted = entry.is_deleted().map_err(|_| Error::InvalidDocument)?;
            if (!include_trash && deleted)
                || (readonly
                    && !entry
                        .outgoing_links()
                        .map_err(|_| Error::InvalidDocument)?
                        .contains(&target))
            {
                continue;
            }
            let private = entry
                .privacy()
                .map_err(|_| Error::InvalidDocument)?
                .encrypted_only;
            result.push(Backlink {
                id,
                state: (!private).then(|| TargetState::from_local(Some(deleted), false)),
            });
        }
        drop(rows);
        drop(statement);
        tx.commit().map_err(|_| Error::Database)?;
        Ok(result)
    }
}

/// Aggregate only the stores selected by the host. Module labels qualify source IDs.
pub fn backlinks_across<'a>(
    stores: impl IntoIterator<Item = (&'a str, &'a SyncStore)>,
    target: Document,
    include_trash: bool,
) -> Result<Vec<(Document, Option<TargetState>)>, Error> {
    let mut result = Vec::new();
    for (label, store) in stores {
        for link in store.backlinks(target, include_trash)? {
            result.push((
                Document::new(label, link.id).map_err(|_| Error::InvalidIdentity)?,
                link.state,
            ));
        }
    }
    result.sort_by_key(|(source, _)| *source);
    Ok(result)
}
