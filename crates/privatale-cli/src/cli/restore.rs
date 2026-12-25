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
//! Translate a validated logical backup into private local profile stores.
use crate::{
    Result, Safe,
    profile::{
        BUDGET, Paths,
        backup_restore::{Credentials, Stage},
    },
};
use privatale_core::{
    backup_v1::{Blob, Document, Error, Manifest, RestoreStage},
    documents::Entry,
    native_store::{Store, SyncStore},
};
use std::{
    fs::{File, OpenOptions},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

pub(super) fn prepare_credentials(password: Option<&str>) -> Result<Credentials> {
    Credentials::prepare(password)
}

pub(super) struct Import {
    // Close SQLite before discarding the private tree on any failure.
    store: Option<(String, SyncStore)>,
    stage: Stage,
}

impl Import {
    pub(super) fn start(
        path: &Paths,
        manifest: &Manifest,
        code: &[u8; 32],
        credentials: Credentials,
    ) -> Result<Self> {
        let stage = Stage::new(path, manifest.owner, code, credentials)?;
        let import = Self { stage, store: None };
        for label in &manifest.modules {
            if label != "journal" {
                // A selected module can be empty in the archive.
                drop(import.open_store(label, true)?);
            }
        }
        Ok(import)
    }

    fn media_root(&self, label: &str) -> PathBuf {
        if label == "journal" {
            self.stage.paths().root()
        } else {
            self.stage.paths().root().join("modules").join(label)
        }
    }

    fn open_store(&self, label: &str, create: bool) -> Result<SyncStore> {
        let config = self.stage.config();
        let keys = self.stage.keys();
        let (dir, key) = if label == "journal" {
            (self.stage.paths().store(), config.dbkey(keys))
        } else {
            let modules = self.stage.paths().root().join("modules");
            let parent = privatale_sync::secure::directory(&modules)?;
            (parent.join(label), config.module_dbkey(keys, label))
        };
        let open = if create { Store::create } else { Store::open };
        let raw = open(
            &dir,
            &key,
            config.owner,
            config.device,
            *keys.marker(),
            BUDGET,
        )
        .safe("E_STORE")?;
        raw.protect_memory().safe("E_MEMORY")?;
        let mut store = if label == "journal" {
            SyncStore::new(raw)
        } else {
            let stream = privatale_core::stream_v1::module_id(keys.amk(), &config.owner, label);
            SyncStore::for_stream(raw, stream)
        }
        .safe("E_STORE")?;
        if !store.keep_local().safe("E_STORE")? {
            return Err("E_STORE");
        }
        Ok(store)
    }
}

impl RestoreStage for Import {
    type Output = Manifest;
    type BlobWriter = File;

    fn document(&mut self, doc: &Document, entry: &Entry) -> std::result::Result<(), Error> {
        if self
            .store
            .as_ref()
            .is_none_or(|(label, _)| *label != doc.module)
        {
            // Keep at most one SQLCipher module open while processing the archive.
            self.store = None;
            self.store = Some((
                doc.module.clone(),
                self.open_store(&doc.module, false).map_err(Error::Stage)?,
            ));
        }
        self.store
            .as_mut()
            .unwrap()
            .1
            .import_backup_entry(entry)
            .safe("E_STORE")
            .map_err(Error::Stage)
    }

    fn open_blob(&mut self, blob: &Blob) -> std::result::Result<File, Error> {
        let dir = self
            .media_root(&blob.module)
            .join("media")
            .join(crate::hex(&blob.doc_id));
        let dir = privatale_sync::secure::directory(&dir).map_err(Error::Stage)?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir.join(crate::hex(&blob.id)))
            .map_err(Error::Io)
    }

    fn finish_blob(&mut self, _: &Blob, writer: File) -> std::result::Result<(), Error> {
        writer.sync_all().map_err(Error::Io)
    }

    fn commit(mut self, manifest: Manifest) -> std::result::Result<Manifest, Error> {
        for blob in manifest.blobs.iter().filter(|blob| blob.size.is_none()) {
            let media =
                crate::media::Media::open(&self.media_root(&blob.module)).map_err(Error::Stage)?;
            let amk = self.stage.keys().amk();
            let stream = if blob.module == "journal" {
                manifest.owner
            } else {
                privatale_core::stream_v1::module_id(amk, &manifest.owner, &blob.module)
            };
            media
                .record_restore_omission(amk, stream, blob.doc_id, blob.id)
                .map_err(Error::Stage)?;
        }
        drop(self.store.take());
        let keys = self.stage.keys();
        let config = self.stage.config();
        use privatale_core::operations::migration::{self, Step};
        let required = migration::run(|step| -> std::result::Result<(), Error> {
            let label = match step {
                Step::JournalTags => "journal",
                Step::Module(label) if manifest.modules.iter().any(|m| m == label) => label,
                Step::Module(_) => return Ok(()),
            };
            if label == privatale_core::stream_v1::CONTACTS {
                let mut store = self.open_store(label, false).map_err(Error::Stage)?;
                store
                    .migrate_contacts(&config.module_dbkey(keys, label), keys.amk())
                    .map_err(|e| Error::Stage(crate::profile::store_error(e, "E_STORE")))?;
                store
                    .normalize_contact_links(keys.amk(), 1)
                    .safe("E_STORE")
                    .map_err(Error::Stage)?;
                privatale_core::native_store::discard_migration_backup(&self.media_root(label))
                    .map_err(|e| Error::Stage(crate::profile::store_error(e, "E_STORE")))?;

                return Ok(());
            }
            let mut store = self.open_store(label, false).map_err(Error::Stage)?;
            let migration = if label == "journal" {
                store.migrate_journal(&config.dbkey(keys), keys.amk())
            } else {
                store.migrate_finance_tags(&config.module_dbkey(keys, label), keys.amk())
            };
            migration.map_err(|e| Error::Stage(crate::profile::store_error(e, "E_STORE")))?;
            if !store
                .pending_tag_names()
                .safe("E_STORE")
                .map_err(Error::Stage)?
                .is_empty()
            {
                let tags = privatale_core::stream_v1::TAGS;
                let create = !self.media_root(tags).try_exists().map_err(Error::Io)?;
                let mut catalogue = self.open_store(tags, create).map_err(Error::Stage)?;
                crate::agent::tags::migrate_store(&mut store, &mut catalogue, keys.amk(), 1)
                    .map_err(Error::Stage)?;
            }
            let dir = if label == "journal" {
                self.stage.paths().store()
            } else {
                self.media_root(label)
            };
            privatale_core::native_store::discard_migration_backup(&dir)
                .map_err(|e| Error::Stage(crate::profile::store_error(e, "E_STORE")))?;

            Ok(())
        })?;
        crate::profile::remember_floor(self.stage.paths(), config, keys, required)
            .map_err(Error::Stage)?;
        self.stage.publish().map_err(Error::Stage)?;
        Ok(manifest)
    }
}
