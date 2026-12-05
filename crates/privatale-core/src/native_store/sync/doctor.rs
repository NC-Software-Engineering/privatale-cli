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
//! Read-only checks on an unlocked stream. Only fixed codes and identifiers leave this module.
use super::*;
use crate::stream_v1::MODULE_FIELDS;
use serde::Serialize;

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepReport {
    pub documents: u64,
    pub blobs: u64,
    pub blobs_not_cached: u64,
    pub queued: u64,
    pub counts: BTreeMap<&'static str, u64>,
    pub ids: BTreeMap<&'static str, Vec<String>>,
}

impl DeepReport {
    fn issue(&mut self, code: &'static str, id: Option<DocumentId>) {
        *self.counts.entry(code).or_default() += 1;
        if let Some(id) = id {
            let ids = self.ids.entry(code).or_default();
            if ids.len() < 16 {
                ids.push(format!("{:032x}", u128::from_be_bytes(id)));
            }
        }
    }
}

impl SyncStore {
    pub fn deep_report(
        &self,
        label: &str,
        dir: &Path,
        mut available: BTreeSet<(DocumentId, [u8; 16])>,
        mut open: impl FnMut(DocumentId, [u8; 16]) -> Result<Option<BackupBlobFile>, Error>,
    ) -> DeepReport {
        let mut report = DeepReport::default();
        let db = &self.store.db;
        let installed = |index: &Projection| {
            has_table(db, "main", "derived_versions").unwrap_or(false)
                && db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM derived_versions WHERE name=?1)",
                        [index.name],
                        |r| r.get::<_, bool>(0),
                    )
                    .unwrap_or(true)
        };
        let check_search = label == "journal"
            && (installed(&SEARCH) || has_table(db, "main", "journal_search_ids").unwrap_or(false));
        let mut search_ok = !check_search || self.search_structure_valid();
        let links = if label == "contacts" {
            &backlinks::CONTACT_LINKS
        } else {
            &backlinks::LINKS
        };
        let check_links =
            installed(links) || has_table(db, "main", "backlink_sources").unwrap_or(false);
        let mut links_ok = !check_links || links.matches(db).unwrap_or(false);
        let mut after = None;
        let mut complete = true;
        loop {
            let Ok(page) = self.document_page(after) else {
                report.issue("document_scan", None);
                complete = false;
                break;
            };
            if page.is_empty() {
                break;
            }
            for id in page {
                after = Some(id);
                let saved = match self.load(id) {
                    Ok(Some(saved)) => saved,
                    Ok(None) => continue,
                    Err(_) => {
                        report.issue("document_invalid", Some(id));
                        complete = false;
                        continue;
                    }
                };
                report.documents += 1;
                let entry = &saved.entry;
                if check_search && search_ok {
                    search_ok = self.search_row_matches(id, entry).unwrap_or(false);
                }
                if check_links && links_ok {
                    links_ok = self
                        .backlink_row_matches(id, entry, label == "contacts")
                        .unwrap_or(false);
                }
                let valid = match label {
                    "finance" => entry.module_values().is_ok_and(|fields| {
                        crate::documents::finance::Record::read(
                            &format!("{:032x}", u128::from_be_bytes(id)),
                            fields,
                        )
                        .is_ok()
                    }),
                    "tags" => crate::documents::tags::Tag::read(entry).is_ok(),
                    "contacts" => crate::documents::contacts::fields(entry).is_ok(),
                    _ => entry.kind().is_ok(),
                };
                if !valid {
                    report.issue("descriptor_invalid", Some(id));
                }
                let Ok(attachments) = entry.attachments() else {
                    report.issue("document_invalid", Some(id));
                    complete = false;
                    continue;
                };
                let mut synced_blobs = None;
                for a in attachments.into_values() {
                    let present = available.remove(&(id, a.blob_id));
                    if a.deleted && !present {
                        continue;
                    }
                    report.blobs += 1;
                    let mut blob = match open(id, a.blob_id) {
                        Ok(Some(blob)) => blob,
                        Ok(None) => {
                            // A pulled reference may precede the first local download.
                            let synced = synced_blobs.get_or_insert_with(|| {
                                base_entry(db, id, self.store.replica, self.store.budget)
                                    .and_then(|entry| {
                                        entry
                                            .map(|e| {
                                                e.attachments().map_err(|_| Error::InvalidDocument)
                                            })
                                            .transpose()
                                    })
                                    .map(|attachments| {
                                        attachments
                                            .unwrap_or_default()
                                            .into_values()
                                            .map(|a| a.blob_id)
                                            .collect::<BTreeSet<_>>()
                                    })
                            });
                            match synced {
                                Ok(ids) if !present && ids.contains(&a.blob_id) => {
                                    report.blobs_not_cached += 1
                                }
                                Err(_) => report.issue("document_invalid", Some(id)),
                                _ => report.issue("blob_missing", Some(a.blob_id)),
                            }
                            continue;
                        }
                        Err(_) => {
                            report.issue("blob_unreadable", Some(a.blob_id));
                            continue;
                        }
                    };
                    if !backup::check_local_media(&mut blob, self.store.owner, id, &a) {
                        report.issue("blob_invalid", Some(a.blob_id));
                    }
                }
            }
        }
        if check_search && (!search_ok || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM journal_fts WHERE rowid NOT IN (SELECT search_id FROM journal_search_ids)) OR EXISTS(SELECT 1 FROM journal_search_ids WHERE id NOT IN (SELECT id FROM documents))",
            [],|r|r.get::<_,bool>(0)).unwrap_or(true)) {
            report.issue("search_rebuild",None);
            self.rebuild_search.set(true);
        }
        if check_links && (!links_ok || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM backlink_sources WHERE id NOT IN (SELECT id FROM documents)) OR EXISTS(SELECT 1 FROM backlink_targets WHERE source NOT IN (SELECT id FROM backlink_sources))",
            [],|r|r.get::<_,bool>(0)).unwrap_or(true)) {report.issue("backlinks_rebuild",None);}
        if complete {
            for (_, blob) in available {
                report.issue("blob_orphan", Some(blob));
            }
        }
        if self.check_queue(dir, &mut report).is_err() {
            report.issue("queue_invalid", None);
        }
        report
    }

    fn backlink_row_matches(
        &self,
        id: DocumentId,
        entry: &Entry,
        contacts: bool,
    ) -> Result<bool, Error> {
        let db = &self.store.db;
        if !db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM backlink_sources WHERE id=?1)",
                [id],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| Error::Database)?
        {
            // A missing source is queued for lazy indexing.
            return Ok(true);
        }
        let expected = entry
            .outgoing_links_in(contacts)
            .map_err(|_| Error::InvalidDocument)?;
        let mut stmt = db
            .prepare("SELECT module,target FROM backlink_targets WHERE source=?1")
            .map_err(|_| Error::Database)?;
        let mut rows = stmt.query([id]).map_err(|_| Error::Database)?;
        let mut count = 0;
        while let Some(row) = rows.next().map_err(|_| Error::Database)? {
            let label: String = row.get(0).map_err(|_| Error::InvalidSchema)?;
            let target = crate::references::Document::new(
                &label,
                row.get(1).map_err(|_| Error::InvalidSchema)?,
            )
            .map_err(|_| Error::InvalidSchema)?;
            if !expected.contains(&target) {
                return Ok(false);
            }
            count += 1;
        }
        Ok(expected.len() == count)
    }

    fn search_structure_valid(&self) -> bool {
        let db = &self.store.db;
        SEARCH.matches(db).unwrap_or(false)
            && db
                .query_row("PRAGMA integrity_check('journal_fts')", [], |row| {
                    row.get::<_, String>(0)
                })
                .is_ok_and(|value| value == "ok")
    }

    /// On first use of an existing search index, verify completed rows so a restart
    /// between diagnosis and search cannot lose a requested rebuild.
    pub(super) fn verify_existing_search(&self) -> Result<bool, Error> {
        let db = &self.store.db;
        if !self.search_structure_valid() {
            return Ok(false);
        }
        let mut stmt = db
            .prepare("SELECT id FROM journal_search_ids")
            .map_err(|_| Error::Database)?;
        let mut rows = stmt.query([]).map_err(|_| Error::Database)?;
        while let Some(row) = rows.next().map_err(|_| Error::Database)? {
            let id = row.get(0).map_err(|_| Error::InvalidSchema)?;
            let Some(saved) = self.load(id)? else {
                return Ok(false);
            };
            if !self.search_row_matches(id, &saved.entry)? {
                return Ok(false);
            }
        }
        db.query_row("SELECT NOT EXISTS(SELECT 1 FROM journal_fts WHERE rowid NOT IN (SELECT search_id FROM journal_search_ids))",[],|r|r.get(0)).map_err(|_|Error::Database)
    }

    fn search_row_matches(&self, id: DocumentId, entry: &Entry) -> Result<bool, Error> {
        let row:Option<(Option<String>,Option<String>,Option<String>)>=self.store.db.query_row(
            "SELECT i.first_day,i.last_day,f.body FROM journal_search_ids i LEFT JOIN journal_fts f ON f.rowid=i.search_id WHERE i.id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))
        ).optional().map_err(|_|Error::Database)?;
        let Some((first, last, body)) = row else {
            // Inserts and invalidations leave a gap until the next search.
            return Ok(true);
        };
        let Some(text) = entry
            .projected_text(
                crate::stream_v1::JOURNAL,
                &MODULE_FIELDS,
                crate::documents::TextAudience::LocalSearch,
            )
            .map_err(|_| Error::InvalidDocument)?
        else {
            return Ok(body.is_none() && first.is_none() && last.is_none());
        };
        let date = entry.entry_date().map_err(|_| Error::InvalidDocument)?;
        let (start, end, _, _) =
            crate::documents::dates::order_key(&date, 0, id).map_err(|_| Error::InvalidDocument)?;
        Ok(first.as_ref() == Some(&start)
            && last.as_ref() == Some(&end)
            && body.as_deref() == Some(text.as_str()))
    }

    fn check_queue(&self, dir: &Path, report: &mut DeepReport) -> Result<(), Error> {
        let db = Connection::open_with_flags(
            dir.join("mailbox.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| Error::Database)?;
        super::super::check_mailbox(&db, "main", self.store.owner)?;
        let expected = super::super::identity(&self.store.db)?.pair_id;
        let paired: DocumentId = db
            .query_row("SELECT pair_id FROM identity WHERE id=1", [], |r| r.get(0))
            .map_err(|_| Error::Database)?;
        if paired != expected {
            return Err(Error::WrongMailbox);
        }
        let mut sql=if has_table(&db,"main","outbox_order")? {
            "SELECT o.item,o.doc,o.device,o.key_version,o.epoch,o.ciphertext,NULL,0,q.base,coalesce(q.sent,1) FROM outbox o LEFT JOIN outbox_order q ON q.item=o.item"
        } else {
            "SELECT item,doc,device,key_version,epoch,ciphertext,NULL,0,NULL,1 FROM outbox"
        }.to_owned();
        if has_table(&db, "main", "snapshot_inflight")? {
            sql.push_str(" UNION ALL SELECT item,doc,device,version,epoch,ciphertext,covers,1,NULL,0 FROM snapshot_inflight");
        }
        let mut stmt = db.prepare(&sql).map_err(|_| Error::Database)?;
        let mut rows = stmt.query([]).map_err(|_| Error::Database)?;
        while let Some(row) = rows.next().map_err(|_| Error::Database)? {
            report.queued += 1;
            let item = row.get::<_, DocumentId>(0).ok();
            let checked = (|| -> Result<(), Error> {
                let item_id = item.ok_or(Error::InvalidSchema)?;
                let key_version = row.get(3).map_err(|_| Error::InvalidSchema)?;
                if key_version == 0 {
                    return Err(Error::InvalidSchema);
                }
                if let Some(base) = row
                    .get::<_, Option<Vec<u8>>>(8)
                    .map_err(|_| Error::InvalidSchema)?
                {
                    number(base)?;
                }
                let sent: i64 = row.get(9).map_err(|_| Error::InvalidSchema)?;
                if !(0..=1).contains(&sent) {
                    return Err(Error::InvalidSchema);
                }
                let key = self.keys.get(&key_version).ok_or(Error::MissingKey)?;
                let snapshot: bool = row.get(7).map_err(|_| Error::InvalidSchema)?;
                let c = sync_item_v1::Context {
                    owner_id: self.store.owner,
                    item_id,
                    doc_id: row.get(1).map_err(|_| Error::InvalidSchema)?,
                    device_id: row.get(2).map_err(|_| Error::InvalidSchema)?,
                    key_version,
                    epoch: number(row.get(4).map_err(|_| Error::InvalidSchema)?)?,
                    covers_up_to_seq: row
                        .get::<_, Option<Vec<u8>>>(6)
                        .map_err(|_| Error::InvalidSchema)?
                        .map(number)
                        .transpose()?,
                    kind: if snapshot {
                        sync_item_v1::Kind::Snapshot
                    } else {
                        outbox_kind(&db, item_id)?
                    },
                };
                let bytes = row
                    .get_ref(5)
                    .map_err(|_| Error::InvalidSchema)?
                    .as_blob()
                    .map_err(|_| Error::InvalidSchema)?;
                if !well_formed(bytes) {
                    return Err(Error::InvalidSchema);
                }
                Ring::new(key, key_version, &self.keys)
                    .in_stream(self.stream)
                    .open(&c, bytes)?;
                Ok(())
            })();
            if let Err(e) = checked {
                report.issue(
                    match e {
                        Error::MissingKey => "key_version_missing",
                        Error::UnsupportedBody | Error::InvalidDocument => "descriptor_invalid",
                        _ => "queue_invalid",
                    },
                    item,
                );
            }
        }
        Ok(())
    }
}
