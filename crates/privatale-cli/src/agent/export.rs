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
use super::*;
use privatale_core::{
    export_json::writer::{Directory, Filters, JournalWriter, Output},
    references::TargetState,
    stream_v1::JOURNAL,
};
use std::{
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Options {
    pub attachments: bool,
    pub single_file: bool,
    pub filters: Filters,
}
struct Destination {
    file: fs::File,
    directory: Option<PathBuf>,
    created: Vec<PathBuf>,
}
impl Destination {
    fn new(fd: Option<OwnedFd>, single: bool) -> Result<Self> {
        let file = if single {
            passed_file(fd, true)?
        } else {
            fs::File::from(fd.ok_or("E_PROTOCOL")?)
        };
        let m = file.metadata().safe("E_OUTPUT")?;
        if m.mode() & 0o777 != if single { 0o600 } else { 0o700 } || m.uid() != secure::uid() {
            return Err("E_OUTPUT");
        }
        let directory = if single {
            None
        } else {
            let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            if !m.is_dir() || fs::read_dir(&path).safe("E_OUTPUT")?.next().is_some() {
                return Err("E_OUTPUT");
            }
            Some(path)
        };
        Ok(Self {
            file,
            directory,
            created: Vec::new(),
        })
    }
    fn create(&mut self, name: &str) -> Result<fs::File> {
        let path = self.directory.as_ref().ok_or("E_OUTPUT")?.join(name);
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .safe("E_OUTPUT")?;
        self.created.push(path);
        Ok(f)
    }
}
impl Directory for Destination {
    fn file(
        &mut self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if name == "manifest.json" {
            self.file.sync_all()?;
        }
        let mut f = self.create(name).map_err(io::Error::other)?;
        write(&mut f)?;
        f.sync_all()
    }
}
pub(super) fn write(
    p: &Paths,
    c: &Config,
    a: &Active,
    r: &Request,
    fd: Option<OwnedFd>,
) -> Result<Reply> {
    let options: Options = serde_json::from_str(&r.body).safe("E_PROTOCOL")?;
    options.filters.validate().safe("E_USAGE")?;
    let mut dest = Destination::new(fd, options.single_file)?;
    let catalog = tags::local_catalog(p, c, a)?;
    let result = produce(
        &a.store,
        catalog.as_ref(),
        MediaInput {
            root: &p.root(),
            owner: c.owner,
            connect: || media_client(p, c, &a.keys, &a.store, false),
        },
        &options,
        &mut dest,
        |doc| {
            let store;
            let local = if doc.module() == JOURNAL {
                &a.store
            } else {
                store = match module_stream(c, a, doc.module())
                    .and_then(|s| readonly_module(p, c, a, doc.module(), s))
                {
                    Ok(store) => store,
                    Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => {
                        return Ok(TargetState::Unknown);
                    }
                    Err(_) => return Err(privatale_core::export_json::Error::Value),
                };
                &store
            };
            local
                .reference_state(doc.id())
                .map_err(|_| privatale_core::export_json::Error::Value)
        },
    );
    if result.is_err() {
        for path in dest.created.iter().rev() {
            let _ = fs::remove_file(path);
        }
    }
    result.map(|_| Reply::success("saved".into()))
}
struct MediaInput<'a, F> {
    root: &'a std::path::Path,
    owner: [u8; 16],
    connect: F,
}
fn produce(
    store: &SyncStore,
    catalog: Option<&privatale_core::documents::tags::Catalog>,
    source: MediaInput<'_, impl Fn() -> Result<MediaClient>>,
    opt: &Options,
    dest: &mut Destination,
    mut state: impl FnMut(
        privatale_core::references::Document,
    ) -> std::result::Result<TargetState, privatale_core::export_json::Error>,
) -> Result<()> {
    let output = if opt.single_file {
        Output::Single(&mut dest.file)
    } else {
        Output::Directory(dest)
    };
    let mut writer =
        JournalWriter::new(output, opt.attachments, &opt.filters, catalog).safe("E_OUTPUT")?;
    let mut after = None;
    loop {
        let ids = store.document_page(after).safe("E_STORE")?;
        if ids.is_empty() {
            break;
        }
        for id in ids {
            after = Some(id);
            if store.is_retired(id).safe("E_STORE")? {
                continue;
            }
            let saved = store.load(id).safe("E_STORE")?.ok_or("E_DOCUMENT")?;
            writer
                .entry(&saved.entry, saved.revision, &mut state)
                .map_err(|e| {
                    if e.get_ref()
                        .and_then(|e| e.downcast_ref::<privatale_core::export_json::Error>())
                        == Some(&privatale_core::export_json::Error::UnresolvedTag)
                    {
                        "E_EXPORT_UNRESOLVED_TAG"
                    } else if e.kind() == io::ErrorKind::InvalidData {
                        "E_DOCUMENT"
                    } else {
                        "E_OUTPUT"
                    }
                })?;
        }
    }
    let mut media = None;
    let mut client = None;
    let mut failure = None;
    let result = writer.finish(|name, out| {
        let result = (|| -> Result<()> {
            if media.is_none() {
                media = Some(crate::media::Media::open(source.root)?);
            }
            let media = media.as_ref().ok_or("E_MEDIA")?;
            let (id, aid) = name
                .strip_suffix(".bin")
                .and_then(|n| n.split_once('-'))
                .ok_or("E_DOCUMENT")?;
            let id = crate::id(id)?;
            let m = store
                .load(id)
                .safe("E_STORE")?
                .ok_or("E_DOCUMENT")?
                .entry
                .attachment(crate::id(aid)?)
                .safe("E_DOCUMENT")?
                .ok_or("E_DOCUMENT")?;
            if !media.has(id, m.blob_id) && client.is_none() {
                client = Some((source.connect)()?);
            }
            media
                .export(source.owner, id, &m, client.as_mut(), out)
                .map_err(fetch_error)
        })();
        result.map_err(|e| {
            failure = Some(e);
            io::Error::other(e)
        })
    });
    result.map_err(|_| failure.unwrap_or("E_OUTPUT"))?;
    dest.file.sync_all().safe("E_OUTPUT")
}

#[cfg(test)]
mod tests {
    use super::*;
    use privatale_core::{
        documents::{
            CopyIdentity, EpochRecovery, ImportMetadata, ImportOrigin, PrivacyFlag, Replica,
            front_matter::Value,
        },
        export_json::Export,
    };
    use std::{os::unix::fs::DirBuilderExt, path::Path};

    fn assert_no_plaintext(path: &Path, needle: &[u8]) {
        for item in fs::read_dir(path).unwrap() {
            let item = item.unwrap();
            if item.file_type().unwrap().is_dir() {
                assert_no_plaintext(&item.path(), needle);
            } else {
                assert!(
                    !fs::read(item.path())
                        .unwrap()
                        .windows(needle.len())
                        .any(|s| s == needle)
                );
            }
        }
    }

    #[test]
    fn encrypted_profile_exports_equivalent_private_outputs() {
        profile_export(false);
    }
    #[test]
    fn encrypted_profile_exports_with_media() {
        profile_export(true);
    }
    fn profile_export(with_media: bool) {
        let base = std::env::temp_dir().join(format!(
            "privatale-export-{}",
            crate::hex(&crate::uuid().unwrap())
        ));
        struct Temp(PathBuf);
        impl Drop for Temp {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Temp(base.clone());
        let dir = |p: &Path| fs::DirBuilder::new().mode(0o700).create(p).unwrap();
        dir(&base);
        let root = base.join("profile");
        dir(&root);
        let owner = [1; 16];
        let mut store = SyncStore::new(
            Store::create(
                &root.join("store"),
                &[6; 32],
                owner,
                [2; 16],
                [3; 32],
                BUDGET,
            )
            .unwrap(),
        )
        .unwrap();
        let amk = [5; 32];
        let canary = format!("export-{}", crate::hex(&crate::uuid().unwrap()));
        let mut original = Entry::create_imported(
            [1; 16],
            1,
            store.replica(),
            BUDGET,
            &ImportMetadata {
                created_at: 9,
                origin: ImportOrigin {
                    imported_from: "fixture".into(),
                    source_instance: "book".into(),
                    source_id: "page".into(),
                },
            },
            "",
            &canary,
        )
        .unwrap();
        original
            .set_metadata("future", &Value::new("x-new", "true").unwrap())
            .unwrap();
        let cells = [
            ("note", "string", "true"),
            ("amount", "number", "4.25"),
            ("when", "date", "2024-02"),
            ("ready", "bool", "false"),
            (
                "target",
                "ref",
                "privatale:journal/01010101010101010101010101010101",
            ),
            ("items", "yaml", "[null, 1e3]"),
        ];
        for (k, t, v) in cells {
            original
                .set_metadata(k, &Value::new(t, v).unwrap())
                .unwrap();
        }
        let mut remote = Entry::from_snapshot(
            &original.snapshot().unwrap(),
            Replica {
                peer_id: 420,
                device_id: [4; 16],
            },
            BUDGET,
        )
        .unwrap();
        let recovery = original.recovery_base();
        original.splice(0, 0, "added").unwrap();
        remote.splice(0, canary.len(), "updated").unwrap();
        let reset = remote.forget_history().unwrap();
        let EpochRecovery::ConflictCopy { copy, .. } = original
            .recover_epoch(
                &reset,
                Some(&recovery),
                CopyIdentity {
                    id: [3; 16],
                    created_at: 10,
                    source_revision: 1,
                },
            )
            .unwrap()
        else {
            panic!("expected conflict copy")
        };
        store.local_commit(&copy, None, &amk, 1).unwrap();
        store.local_commit(&original, None, &amk, 1).unwrap();
        let mut child = Entry::create(
            [2; 16],
            1,
            store.replica(),
            BUDGET,
            11,
            "2026-03/2026-05",
            &format!("[parent](privatale:journal/{})", crate::hex(&[1; 16])),
        )
        .unwrap();
        child.set_journal_parent(Some([1; 16])).unwrap();
        if with_media {
            let media = crate::media::Media::open(&root).unwrap();
            let sealed = media
                .seal(
                    owner,
                    child.id(),
                    &mut canary.as_bytes(),
                    canary.len() as u64,
                )
                .unwrap();
            child
                .add_named_attachment(
                    &AttachmentSpec {
                        id: [8; 16],
                        blob_id: sealed.blob_id,
                        mime: "text/plain".into(),
                        size: canary.len() as u64,
                        created_at: 11,
                        caption: String::new(),
                        file_key: sealed.file_key,
                    },
                    Some("fixture.txt"),
                )
                .unwrap();
        }
        store.local_commit(&child, None, &amk, 1).unwrap();
        let private_body = crate::hex(&crate::uuid().unwrap());
        let mut protected = Entry::create(
            [7; 16],
            1,
            store.replica(),
            BUDGET,
            12,
            "2024",
            &private_body,
        )
        .unwrap();
        protected
            .set_privacy(PrivacyFlag::EncryptedOnly, true)
            .unwrap();
        store.local_commit(&protected, None, &amk, 1).unwrap();
        let folder = base.join("out");
        dir(&folder);
        let mut target =
            Destination::new(Some(fs::File::open(&folder).unwrap().into()), false).unwrap();
        let opt = Options {
            attachments: true,
            single_file: false,
            filters: Filters::default(),
        };
        let resolve = |d: privatale_core::references::Document| {
            store
                .reference_state(d.id())
                .map_err(|_| privatale_core::export_json::Error::Value)
        };
        produce(
            &store,
            None,
            MediaInput {
                root: &root,
                owner,
                connect: || Err("E_MEDIA_MISSING"),
            },
            &opt,
            &mut target,
            resolve,
        )
        .unwrap();
        assert_eq!(
            target.created.last().unwrap().file_name().unwrap(),
            "manifest.json"
        );
        assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o777, 0o700);
        for f in &target.created {
            assert_eq!(fs::metadata(f).unwrap().mode() & 0o777, 0o600);
        }
        let bundle_path = base.join("bundle.json");
        let bundle_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&bundle_path)
            .unwrap();
        let mut dest = Destination {
            file: bundle_file,
            directory: None,
            created: vec![],
        };
        let opt = Options {
            single_file: true,
            ..opt
        };
        produce(
            &store,
            None,
            MediaInput {
                root: &root,
                owner,
                connect: || Err("E_MEDIA_MISSING"),
            },
            &opt,
            &mut dest,
            resolve,
        )
        .unwrap();
        let bytes = fs::read(&bundle_path).unwrap();
        let decoded = Export::decode(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        let Export::Bundle(bundle) = decoded else {
            panic!("expected bundle")
        };
        assert_eq!(bundle.manifest.omitted_encrypted_only, 1);
        assert_eq!(bundle.entries.len(), 3);
        assert_eq!(
            bundle.entries[2].copy_of.as_deref(),
            Some(format!("journal/{}", crate::hex(&[1; 16])).as_str())
        );
        assert_eq!(bundle.entries[0].source_id.as_deref(), Some("page"));
        for (k, t, v) in cells {
            let cell = &bundle.entries[0].meta[k];
            assert_eq!((cell.kind.as_str(), cell.value.as_str()), (t, v));
        }
        assert_eq!(bundle.entries[0].meta["future"].kind, "x-new");
        assert_eq!(bundle.entries[1].internal_links[0].state, "active");
        if with_media {
            assert_eq!(bundle.files.len(), 1);
            assert_eq!(
                bundle.entries[1].attachments[0].file_name.as_deref(),
                Some("fixture.txt")
            );
        }
        assert_eq!(
            fs::read(folder.join("manifest.json")).unwrap(),
            privatale_core::export_json::canonical(&bundle.manifest).unwrap()
        );
        for r in bundle.entries {
            assert_eq!(
                fs::read(folder.join(format!("{}.json", r.id))).unwrap(),
                privatale_core::export_json::canonical(&r).unwrap()
            );
        }
        for (f, data) in bundle.files {
            assert_eq!(fs::read(folder.join(f)).unwrap(), canary.as_bytes());
            assert_eq!(data, crate::hex(canary.as_bytes()));
        }
        assert_no_plaintext(&base, private_body.as_bytes());
        assert_no_plaintext(&root, canary.as_bytes());
        let oracle = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/oracles/export_json_v1_oracle.py");
        assert!(
            std::process::Command::new("python3")
                .arg(oracle)
                .arg(&folder)
                .arg(&bundle_path)
                .status()
                .unwrap()
                .success()
        );
        let filtered = base.join("filtered");
        dir(&filtered);
        let mut dest =
            Destination::new(Some(fs::File::open(&filtered).unwrap().into()), false).unwrap();
        let opt = Options {
            single_file: false,
            filters: Filters {
                since: Some("2026-04-01".into()),
                ..Default::default()
            },
            ..opt
        };
        produce(
            &store,
            None,
            MediaInput {
                root: &root,
                owner,
                connect: || Err("E_MEDIA_MISSING"),
            },
            &opt,
            &mut dest,
            resolve,
        )
        .unwrap();
        let Export::Manifest(m) =
            Export::decode(&fs::read(filtered.join("manifest.json")).unwrap()).unwrap()
        else {
            panic!("expected manifest")
        };
        assert_eq!(m.records, vec![crate::hex(&[2; 16])]);
        assert_eq!(m.omitted_encrypted_only, 0);
    }
}
