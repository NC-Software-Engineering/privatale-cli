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
use privatale_core::stream_v1::MODULE_FIELDS;
use privatale_core::{
    export_json::writer::{Directory, Filters, JournalWriter, Output},
    references::TargetState,
    stream_v1::JOURNAL,
};
use std::{
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Options {
    pub attachments: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_sensitive: bool,
    pub single_file: bool,
    pub filters: Filters,
}
struct Destination {
    file: fs::File,
    directory: Option<PathBuf>,
    created: Vec<PathBuf>,
    groups: std::collections::BTreeMap<String, fs::File>,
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
            groups: Default::default(),
        })
    }
    fn create(&mut self, name: &str) -> Result<fs::File> {
        let path = if let Some((label, name)) = name.split_once('/') {
            let group = self.groups.get(label).ok_or("E_OUTPUT")?;
            PathBuf::from(format!("/proc/self/fd/{}", group.as_raw_fd())).join(name)
        } else {
            self.directory.as_ref().ok_or("E_OUTPUT")?.join(name)
        };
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
    fn module_directory(&mut self, label: &str) -> io::Result<()> {
        let path = self
            .directory
            .as_ref()
            .ok_or_else(|| io::Error::other("E_OUTPUT"))?
            .join(label);
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        let group = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path);
        match group {
            Ok(group) => {
                self.groups.insert(label.to_owned(), group);
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_dir(path);
                Err(err)
            }
        }
    }

    fn file(
        &mut self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        if name == "manifest.json" {
            for group in self.groups.values() {
                group.sync_all()?;
            }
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
    let catalog =
        if options.filters.module.as_deref() == Some("contacts") && options.filters.tag.is_none() {
            None
        } else {
            tags::local_catalog(p, c, a)?
        };
    let mut modules = Vec::new();
    for label in privatale_core::export_json::modules::LABELS {
        if options
            .filters
            .module
            .as_deref()
            .is_some_and(|m| m != label)
        {
            continue;
        }
        let store = match module_stream(c, a, label)
            .and_then(|stream| readonly_module(p, c, a, label, stream))
        {
            Ok(store) if store.sync_selected().safe("E_STORE")? => Some(store),
            Ok(_) | Err("E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => None,
            Err("E_NOT_FOUND") => continue,
            Err(e) => return Err(e),
        };
        modules.push((label, store));
    }
    let result = produce(
        &a.store,
        catalog.as_ref(),
        MediaInput {
            modules: &modules,
            root: &p.root(),
            owner: c.owner,
            connect: |store: &SyncStore, module| media_client(p, c, &a.keys, store, module),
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
        if let Some(root) = &dest.directory {
            for label in dest.groups.keys() {
                let _ = fs::remove_dir(root.join(label));
            }
        }
    }
    result.map(|_| Reply::success("saved".into()))
}
struct MediaInput<'a, F> {
    modules: &'a [(&'a str, Option<SyncStore>)],
    root: &'a std::path::Path,
    owner: [u8; 16],
    connect: F,
}
fn visit_records(
    store: &SyncStore,
    mut visit: impl FnMut(&Entry, u64) -> Result<()>,
) -> Result<()> {
    let mut after = None;
    loop {
        let ids = store.document_page(after).safe("E_STORE")?;
        if ids.is_empty() {
            return Ok(());
        }
        for id in ids {
            after = Some(id);
            if store.is_retired(id).safe("E_STORE")? {
                continue;
            }
            let saved = store.load(id).safe("E_STORE")?.ok_or("E_DOCUMENT")?;
            visit(&saved.entry, saved.revision)?;
        }
    }
}

fn document_error(error: privatale_core::export_json::Error) -> &'static str {
    match error {
        privatale_core::export_json::Error::UnresolvedTag => "E_EXPORT_UNRESOLVED_TAG",
        _ => "E_DOCUMENT",
    }
}

fn produce(
    store: &SyncStore,
    catalog: Option<&privatale_core::documents::tags::Catalog>,
    source: MediaInput<'_, impl Fn(&SyncStore, bool) -> Result<MediaClient>>,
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
    let journal = opt.filters.module.as_deref().is_none_or(|m| m == JOURNAL);
    let enabled = journal && (store.is_local() || store.sync_selected().safe("E_STORE")?);
    if journal && !enabled {
        writer.disable_journal().safe("E_DOCUMENT")?;
    }
    if enabled {
        visit_records(store, |entry, revision| {
            writer.entry(entry, revision, &mut state).map_err(|e| {
                if let Some(err) = e
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<privatale_core::export_json::Error>())
                {
                    document_error(*err)
                } else if e.kind() == io::ErrorKind::InvalidData {
                    "E_DOCUMENT"
                } else {
                    "E_OUTPUT"
                }
            })
        })?;
    }
    let mut clients = std::collections::BTreeMap::new();
    let mut failure = None;
    let result = writer.finish_with_modules(
        |name, out| {
            let result = (|| -> Result<()> {
                let (label, name) = name.split_once('/').unwrap_or((JOURNAL, name));
                let (store, root) = if label == JOURNAL {
                    (store, source.root.to_owned())
                } else {
                    let selected = source
                        .modules
                        .iter()
                        .find(|(module, _)| *module == label)
                        .and_then(|(_, store)| store.as_ref())
                        .ok_or("E_DOCUMENT")?;
                    (selected, source.root.join("modules").join(label))
                };
                let media = crate::media::Media::open(&root)?;
                let client = clients.entry(label.to_owned()).or_insert(None);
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
                    *client = Some((source.connect)(store, label != JOURNAL)?);
                }
                media
                    .export(source.owner, id, &m, client.as_mut(), out)
                    .map_err(fetch_error)
            })();
            result.map_err(|e| {
                failure = Some(e);
                io::Error::other(e)
            })
        },
        |writer| {
            for (label, module) in source.modules {
                let Some(module) = module else {
                    writer.disabled(label)?;
                    continue;
                };
                writer.group(label, |emit| {
                    visit_records(module, |entry, revision| {
                        if !opt
                            .filters
                            .matches_module(label, entry, catalog)
                            .map_err(document_error)?
                        {
                            return Ok(());
                        }
                        let record = if entry.privacy().safe("E_DOCUMENT")?.encrypted_only {
                            None
                        } else {
                            Some(
                                privatale_core::export_json::modules::ModuleRecord::from_entry_with_fields(
                                    label,
                                    entry,
                                    revision,
                                    catalog,
                                    &MODULE_FIELDS,
                                    opt.include_sensitive,
                                    |id| {
                                        module
                                            .reference_state(id)
                                            .map_err(|_| privatale_core::export_json::Error::Value)
                                    },
                                )
                                .map_err(document_error)?,
                            )
                        };
                        emit(record).map_err(|e| {
                            if e.kind() == io::ErrorKind::InvalidData {
                                "E_DOCUMENT"
                            } else {
                                "E_OUTPUT"
                            }
                        })
                    })
                    .map_err(io::Error::other)
                })?;
            }
            Ok(())
        },
    );
    result.map_err(|error| {
        failure.unwrap_or(match error.to_string().as_str() {
            "E_EXPORT_UNRESOLVED_TAG" => "E_EXPORT_UNRESOLVED_TAG",
            "E_STORE" => "E_STORE",
            "E_DOCUMENT" => "E_DOCUMENT",
            _ => "E_OUTPUT",
        })
    })?;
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

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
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
    fn sensitive_versions_are_filtered_before_writing_files() {
        use privatale_core::documents::contacts;
        use privatale_core::export_json::modules::ModuleRecord;
        use privatale_core::stream_v1::{CONTACTS, FieldDescriptor, ModuleFields};

        let base = std::env::temp_dir().join(format!(
            "privatale-sensitive-{}",
            crate::hex(&crate::uuid().unwrap())
        ));
        let _cleanup = Temp(base.clone());
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let id = crate::uuid().unwrap();
        let mut contact = Entry::create(
            id,
            1,
            Replica {
                device_id: [1; 16],
                peer_id: 1,
            },
            BUDGET,
            0,
            "",
            "",
        )
        .unwrap();
        let canary = crate::hex(&crate::uuid().unwrap());
        for (field, val) in [
            (contacts::Field::Name, "Public"),
            (contacts::Field::Email, canary.as_str()),
            (contacts::Field::Email, "second private version"),
        ] {
            contacts::append(
                &mut contact,
                &crate::hex(&crate::uuid().unwrap()),
                field,
                val,
                Default::default(),
            )
            .unwrap();
        }
        let rules = ModuleFields {
            email: FieldDescriptor { sensitive: true },
            ..Default::default()
        };
        for include in [false, true] {
            let folder = base.join(if include { "included" } else { "filtered" });
            fs::DirBuilder::new().mode(0o700).create(&folder).unwrap();
            let mut dest =
                Destination::new(Some(fs::File::open(&folder).unwrap().into()), false).unwrap();
            let record = ModuleRecord::from_entry_with_fields(
                CONTACTS,
                &contact,
                1,
                None,
                &rules,
                include,
                |_| unreachable!(),
            )
            .unwrap();
            JournalWriter::new(
                Output::Directory(&mut dest),
                false,
                &Filters::default(),
                None,
            )
            .unwrap()
            .finish_with_modules(
                |_, _| unreachable!(),
                |modules| modules.group(CONTACTS, |emit| emit(Some(record))),
            )
            .unwrap();
            let manifest = fs::read(folder.join("manifest.json")).unwrap();
            let Export::Manifest(m) = Export::decode(&manifest).unwrap() else {
                panic!("expected manifest")
            };
            assert_eq!(m.omitted_sensitive, if include { 0 } else { 2 });
            let record = fs::read_to_string(
                folder
                    .join(CONTACTS)
                    .join(format!("{}.json", crate::hex(&id))),
            )
            .unwrap();
            assert!(Export::decode(record.as_bytes()).is_ok());
            assert!(record.contains("Public"));
            assert_eq!(record.contains(&canary), include);
            if !include {
                assert_no_plaintext(&folder, canary.as_bytes());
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
            include_sensitive: false,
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
                modules: &[],
                root: &root,
                owner,
                connect: |_: &SyncStore, _| Err("E_MEDIA_MISSING"),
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
            groups: Default::default(),
        };
        let opt = Options {
            single_file: true,
            ..opt
        };
        produce(
            &store,
            None,
            MediaInput {
                modules: &[],
                root: &root,
                owner,
                connect: |_: &SyncStore, _| Err("E_MEDIA_MISSING"),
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
                modules: &[],
                root: &root,
                owner,
                connect: |_: &SyncStore, _| Err("E_MEDIA_MISSING"),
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
