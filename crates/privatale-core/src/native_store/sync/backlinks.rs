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

pub(super) const LINKS:Projection=Projection{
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

// Contact databases also interpret the historical membership register as a link.
pub(super) const CONTACT_LINKS: Projection = Projection {
    version: 2,
    populate: |store, db, id| project_source(store, db, id, true),
    ..LINKS
};

fn project(store: &SyncStore, db: &Connection, id: DocumentId) -> Result<(), Error> {
    project_source(store, db, id, false)
}

fn project_source(
    store: &SyncStore,
    db: &Connection,
    id: DocumentId,
    contacts: bool,
) -> Result<(), Error> {
    let saved = store.load(id)?.ok_or(Error::InvalidDocument)?;
    db.execute("INSERT INTO backlink_sources VALUES(?1)", [id])
        .map_err(|_| Error::Database)?;
    for target in saved
        .entry
        .outgoing_links_in(contacts)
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
        self.backlinks_in(crate::stream_v1::JOURNAL, target, include_trash)
    }

    pub fn backlinks_in(
        &self,
        source_module: &str,
        target: Document,
        include_trash: bool,
    ) -> Result<Vec<Backlink>, Error> {
        let contacts = source_module == crate::stream_v1::CONTACTS;
        let index = if contacts { &CONTACT_LINKS } else { &LINKS };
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
            self.projection(index)?
        };
        // A read-only lookup inspects missing/invalidated sources and reuses the
        // indexed candidates from completed batches in the same snapshot.
        let cold = readonly && !index.matches(&tx)?;
        let sql = if cold {
            "SELECT id FROM documents WHERE id NOT IN (SELECT doc FROM sync_retired) ORDER BY id"
        } else if readonly {
            "SELECT source FROM backlink_targets WHERE module=?1 AND target=?2
                 AND source NOT IN (SELECT doc FROM sync_retired)
             UNION SELECT id FROM documents WHERE id NOT IN (SELECT id FROM backlink_sources)
                 AND id NOT IN (SELECT doc FROM sync_retired) ORDER BY 1"
        } else {
            "SELECT source FROM backlink_targets WHERE module=?1 AND target=?2 AND source NOT IN (SELECT doc FROM sync_retired) ORDER BY source"
        };
        let mut statement = tx.prepare(sql).map_err(|_| Error::Database)?;
        let mut rows = if cold {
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
                        .outgoing_links_in(contacts)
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
        for link in store.backlinks_in(label, target, include_trash)? {
            result.push((
                Document::new(label, link.id).map_err(|_| Error::InvalidIdentity)?,
                link.state,
            ));
        }
    }
    result.sort_by_key(|(source, _)| *source);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        documents::{Budget, Entry},
        native_store::Store,
    };
    use std::{fs, os::unix::fs::DirBuilderExt};
    #[test]
    fn plaintext_backlink_projection_contains_only_identifiers() {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let base = std::env::temp_dir().join(format!(
            "privatale-link-index-{:x}",
            u128::from_be_bytes(nonce)
        ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        struct Temp(std::path::PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Temp(base.clone());
        let budget = Budget {
            encoded_bytes: 1_000_000,
            text_bytes: 100_000,
        };
        let mut store = SyncStore::new(
            Store::create(
                &base.join("source"),
                &[1; 32],
                [2; 16],
                [3; 16],
                [4; 32],
                budget,
            )
            .unwrap(),
        )
        .unwrap();
        let id = [5; 16];
        let target = Document::new("journal", [6; 16]).unwrap();
        let canary = "UNIQUE BACKLINK BODY SENTINEL";
        let e = Entry::create(
            id,
            1,
            store.replica(),
            budget,
            1,
            "",
            &format!("{canary} [link]({})", target.markdown()),
        )
        .unwrap();
        store.local_commit(&e, None, &[7; 32], 1).unwrap();
        let path = base.join("derived.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE documents(id BLOB PRIMARY KEY)")
            .unwrap();
        db.execute("INSERT INTO documents VALUES(?1)", [id])
            .unwrap();
        db.execute_batch(LINKS.create_sql).unwrap();
        project(&store, &db, id).unwrap();
        let ids: (DocumentId, DocumentId) = db
            .query_row("SELECT source,target FROM backlink_targets", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(ids, (id, target.id()));
        drop(db);
        let bytes = fs::read(path).unwrap();
        assert!(bytes.starts_with(b"SQLite format 3"));
        assert!(!bytes.windows(canary.len()).any(|w| w == canary.as_bytes()));
    }
}
