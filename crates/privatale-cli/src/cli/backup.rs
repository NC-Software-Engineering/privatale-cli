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
//! Local backup creation and authenticated inventory inspection.
use super::{Format, NewOutput, restore, restore_password, secret};
use crate::{Result, Safe, account, agent, profile::Paths, wire::Reply};
use privatale_core::backup_v1::{self, BackupStage, Blob, Document, Error, Manifest};
use std::{
    fs::OpenOptions,
    io::{Cursor, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(clap::Subcommand)]
pub(super) enum Action {
    /// Write a new encrypted backup of the unlocked profile.
    Create {
        #[arg(long)]
        out: PathBuf,
        /// Include attachment references but omit their file contents.
        #[arg(long)]
        no_attachments: bool,
        /// Record missing local attachments as omissions.
        #[arg(long)]
        allow_missing: bool,
    },
    /// Show the clear header or authenticate the archive for a manifest summary.
    Info {
        file: PathBuf,
        /// Read the recovery code from standard input.
        #[arg(long)]
        code_stdin: bool,
    },
    /// Authenticate and validate all documents and attachments without restoring them.
    Verify {
        file: PathBuf,
        #[arg(long, required = true)]
        code_stdin: bool,
    },
    #[command(hide = true)]
    Worker {
        operation: Operation,
        #[arg(long)]
        headless: bool,
        #[arg(long, requires = "headless")]
        password_stdin: bool,
        file: PathBuf,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Operation {
    Info,
    Verify,
    Preview,
    Restore,
}

pub(super) fn create(
    fmt: &Format,
    paths: &Paths,
    out: &Path,
    no_attachments: bool,
    allow_missing: bool,
) -> Result<()> {
    let dest = NewOutput::open(out)?;
    let reply = agent::create_backup(paths, &dest.file, no_attachments, allow_missing, || {
        dest.publish()?;
        dest.parent.sync_all().safe("E_BACKUP_PUBLICATION")
    })?;
    fmt.emit(reply, true)
}

struct Inspect {
    buffer: Zeroizing<Vec<u8>>,
}
impl Inspect {
    fn consume(&mut self, data: &mut dyn Read) -> std::result::Result<(), Error> {
        while data.read(&mut self.buffer)? != 0 {}
        Ok(())
    }
}
impl BackupStage for Inspect {
    type Output = Manifest;
    fn document(&mut self, _: &Document, data: &mut dyn Read) -> std::result::Result<(), Error> {
        self.consume(data)
    }
    fn blob(&mut self, _: &Blob, data: &mut dyn Read) -> std::result::Result<(), Error> {
        self.consume(data)
    }
    fn commit(self, manifest: Manifest) -> std::result::Result<Manifest, Error> {
        Ok(manifest)
    }
}

// Entry::from_snapshot has already validated the common journal schema. Only
// the modules with their own record contracts need an additional projection.
fn valid_module_document(doc: &Document, entry: &privatale_core::documents::Entry) -> bool {
    match doc.module.as_str() {
        privatale_core::stream_v1::TAGS => {
            privatale_core::documents::tags::Tag::read(entry).is_ok()
        }
        privatale_core::stream_v1::CONTACTS => agent::contacts::valid_backup_entry(entry),
        privatale_core::stream_v1::FINANCE => entry
            .module_values()
            .is_ok_and(|values| crate::finance::Record::read(&crate::hex(&doc.id), values).is_ok()),
        _ => true,
    }
}

fn archive_error(e: Error) -> &'static str {
    match e {
        Error::Authentication => "E_BACKUP_AUTH",
        Error::Limit => "E_LIMIT",
        Error::Io(_) => "E_FILE",
        Error::Format | Error::Source => "E_BACKUP_FORMAT",
        Error::InvalidDocument(_) => "E_BACKUP_DOCUMENT",
        Error::InvalidBlob(_) => "E_BACKUP_BLOB",
        Error::Stage(code) => code,
    }
}

/// Keep the frontend out of the recovery-code and decrypted-data path.
pub(super) fn protected(
    fmt: &Format,
    path: &Path,
    operation: Operation,
    target: Option<&Paths>,
    headless: bool,
    password_stdin: bool,
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut worker = std::process::Command::new("/proc/self/exe");
    if fmt.json {
        worker.arg("--json");
    }
    if !fmt.fields.is_empty() {
        worker.args(["--fields", &fmt.fields.join(",")]);
    }
    // Inherit stdin/stdout/stderr. Only the worker reads the recovery code
    // and reports its own diagnostics, including failures to pin memory.
    if let Some(p) = target {
        worker
            .arg("--data-dir")
            .arg(&p.data)
            .arg("--key-dir")
            .arg(&p.vault)
            .arg("--runtime-dir")
            .arg(&p.runtime)
            .arg(format!("--profile={}", p.profile));
    }
    let mode = match operation {
        Operation::Info => "info",
        Operation::Verify => "verify",
        Operation::Preview => "preview",
        Operation::Restore => "restore",
    };
    worker.args(["backup", "worker", mode]);
    if headless {
        worker.arg("--headless");
    }
    if password_stdin {
        worker.arg("--password-stdin");
    }
    if operation == Operation::Restore {
        let parent = std::process::id() as libc::pid_t;
        // SAFETY: this pre-exec hook contains only process-local syscalls.
        // Checking the parent closes the race before the signal was armed.
        unsafe {
            worker.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    let status = worker
        .arg("--")
        .arg(path)
        .status()
        .safe("E_BACKUP_WORKER")?;
    match status.code() {
        Some(0) => Ok(()),
        Some(code) => std::process::exit(code),
        None => Err("E_BACKUP_WORKER"),
    }
}

pub(super) fn inspect(
    fmt: &Format,
    path: &Path,
    operation: Option<Operation>,
    target: Option<&Paths>,
    headless: bool,
    password_stdin: bool,
) -> Result<()> {
    if operation != Some(Operation::Restore) && (headless || password_stdin) {
        return Err("E_USAGE");
    }
    if operation == Some(Operation::Preview) {
        check_new_profile(target.ok_or("E_USAGE")?)?;
    }
    if operation.is_some() {
        crate::secure::memlock_budget()?;
    }
    // Derive the new password wraps before pinning the process and before
    // reading an archive secret. Argon2 alone needs a 64 MiB arena.
    let credentials = if operation == Some(Operation::Restore) {
        let password = headless
            .then(|| restore_password(password_stdin))
            .transpose()?;
        Some(restore::prepare_credentials(
            password.as_deref().map(String::as_str),
        )?)
    } else {
        None
    };
    if operation.is_some() {
        crate::memory_lock::pin_writable()?;
    }
    // Nonblocking open also lets us promptly reject a FIFO passed by mistake.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .safe("E_FILE")?;
    let metadata = file.metadata().safe("E_FILE")?;
    if !metadata.is_file() {
        return Err("E_FILE");
    }
    let size = metadata.len();
    let mut header = [0; backup_v1::HEADER_LEN];
    file.read_exact(&mut header)
        .map_err(|e| archive_error(e.into()))?;
    let code_id = backup_v1::inspect_header(header.as_slice(), size).map_err(|err| {
        if matches!(
            operation,
            Some(Operation::Verify | Operation::Preview | Operation::Restore)
        ) && let Ok(id) = backup_v1::header_code_id(header.as_slice())
        {
            eprintln!("codeId={}", crate::hex(&id));
        }
        archive_error(err)
    })?;
    let mut result = serde_json::json!({"version":1, "size":size, "codeId":crate::hex(&code_id)});
    if let Some(operation) = operation {
        let code = account::parse_code(&secret(true, "Recovery code: ")?)?;
        let input = Cursor::new(header).chain(file);
        if operation != Operation::Info {
            let result = if let Some(credentials) = credentials {
                let paths = target.ok_or("E_USAGE")?;
                backup_v1::restore(
                    input,
                    &code,
                    crate::profile::BUDGET,
                    valid_module_document,
                    |manifest| {
                        check_restore_modules(manifest, &unsupported_modules(manifest))
                            .map_err(Error::Stage)?;
                        restore::Import::start(paths, manifest, &code, credentials)
                            .map_err(Error::Stage)
                    },
                )
            } else {
                backup_v1::verify(input, &code, crate::profile::BUDGET, valid_module_document)
            };
            let manifest = result.map_err(|err| {
                match &err {
                    Error::InvalidDocument(id) | Error::InvalidBlob(id) => {
                        eprintln!("objectId={}", crate::hex(id));
                    }
                    Error::Stage(_) => {}
                    _ => eprintln!("codeId={}", crate::hex(&code_id)),
                }
                archive_error(err)
            })?;
            let unsupported = unsupported_modules(&manifest);
            if operation == Operation::Preview {
                check_restore_modules(&manifest, &unsupported)?;
                check_new_profile(target.ok_or("E_USAGE")?)?;
            }
            return report(
                fmt,
                &manifest,
                &unsupported,
                target,
                operation == Operation::Restore,
            );
        }
        let manifest = backup_v1::decode(
            input,
            &code,
            Inspect {
                buffer: Zeroizing::new(vec![0; 8192]),
            },
        )
        .map_err(archive_error)?;
        result["createdAt"] = manifest.created_at.into();
        result["modules"] = serde_json::json!(manifest.modules);
        result["documentCount"] = manifest.documents.len().into();
        result["attachmentCount"] = manifest.blobs.len().into();
        result["omittedAttachmentCount"] = manifest
            .blobs
            .iter()
            .filter(|b| b.size.is_none())
            .count()
            .into();
    }
    fmt.emit(Reply::success(result.to_string()), true)
}

fn unsupported_modules(manifest: &Manifest) -> Vec<&str> {
    manifest
        .modules
        .iter()
        .map(String::as_str)
        .filter(|&label| {
            label != "journal" && !privatale_core::stream_v1::modules().any(|known| known == label)
        })
        .collect()
}

fn check_restore_modules(manifest: &Manifest, unsupported: &[&str]) -> Result<()> {
    if !unsupported.is_empty() {
        // The authenticated labels have passed the ASCII allowlist.
        eprintln!("unsupportedModules={}", unsupported.join(","));
        return Err("E_BACKUP_MODULE");
    }
    if !manifest.modules.iter().any(|label| label == "journal") {
        return Err("E_BACKUP_JOURNAL");
    }
    Ok(())
}

fn check_new_profile(p: &Paths) -> Result<()> {
    use privatale_sync::secure::prospective_directory;
    let data = prospective_directory(&p.data)?;
    let vault = prospective_directory(&p.vault)?;
    if vault.starts_with(&data) || data.starts_with(&vault) {
        return Err("E_VAULT_LOCATION");
    }
    for path in [p.root(), p.vault_file()] {
        match std::fs::symlink_metadata(path) {
            Ok(_) => return Err("E_EXISTS"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("E_PATH"),
        }
    }
    Ok(())
}

pub(super) const RESTORE_FIELDS: &[&str] = &[
    "verified",
    "modules",
    "unsupportedModules",
    "documentCount",
    "attachmentCount",
    "includedAttachmentCount",
    "omittedAttachmentCount",
    "omittedAttachments",
    "dryRun",
    "profile",
    "restored",
];
pub(super) const VERIFY_FIELDS: &[&str] = RESTORE_FIELDS.split_at(RESTORE_FIELDS.len() - 3).0;

struct Omissions<'a>(&'a [Blob]);

impl serde::Serialize for Omissions<'_> {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Omitted<'a> {
            module: &'a str,
            document_id: String,
            blob_id: String,
        }
        let mut sequence = serializer.serialize_seq(None)?;
        for blob in self.0.iter().filter(|b| b.size.is_none()) {
            sequence.serialize_element(&Omitted {
                module: &blob.module,
                document_id: crate::hex(&blob.doc_id),
                blob_id: crate::hex(&blob.id),
            })?;
        }
        sequence.end()
    }
}

// Stream the authenticated inventory directly to the selected output. Building
// a second tree of omission objects can exhaust the worker's locked memory.
fn report(
    fmt: &Format,
    manifest: &Manifest,
    unsupported: &[&str],
    target: Option<&Paths>,
    restored: bool,
) -> Result<()> {
    use serde::{Serializer, ser::SerializeMap};
    let mut out = std::io::stdout().lock();
    let omitted = manifest.blobs.iter().filter(|b| b.size.is_none()).count();
    if !fmt.json && out.is_terminal() {
        if let Some(p) = target {
            let heading = if restored {
                "Restored profile"
            } else {
                "Restore preview for profile"
            };
            writeln!(out, "{heading} {}:", p.profile).safe("E_OUTPUT")?;
        } else {
            writeln!(out, "Backup verified.").safe("E_OUTPUT")?;
        }
        writeln!(out, "Modules: {}", manifest.modules.join(", ")).safe("E_OUTPUT")?;
        if !unsupported.is_empty() {
            writeln!(
                out,
                "Unsupported modules: {}. Restore requires a version that supports them.",
                unsupported.join(", ")
            )
            .safe("E_OUTPUT")?;
        }
        writeln!(
            out,
            "Documents: {}. Attachments: {} included, {} omitted.",
            manifest.documents.len(),
            manifest.blobs.len() - omitted,
            omitted
        )
        .safe("E_OUTPUT")?;
        for b in manifest.blobs.iter().filter(|b| b.size.is_none()) {
            writeln!(
                out,
                "Omitted blob {} for {}/{}",
                crate::hex(&b.id),
                b.module,
                crate::hex(&b.doc_id)
            )
            .safe("E_OUTPUT")?;
        }
        return Ok(());
    }
    let mut ser = serde_json::Serializer::new(&mut out);
    let mut map = ser.serialize_map(None).safe("E_OUTPUT")?;
    let selected = |key: &str| fmt.fields.is_empty() || fmt.fields.iter().any(|f| f == key);
    macro_rules! field {
        ($key:literal, $val:expr) => {
            if selected($key) {
                map.serialize_entry($key, $val).safe("E_OUTPUT")?;
            }
        };
    }
    field!("verified", &true);
    field!("modules", &manifest.modules);
    field!("unsupportedModules", &unsupported);
    field!("documentCount", &manifest.documents.len());
    field!("attachmentCount", &manifest.blobs.len());
    field!("includedAttachmentCount", &(manifest.blobs.len() - omitted));
    field!("omittedAttachmentCount", &omitted);
    field!("omittedAttachments", &Omissions(&manifest.blobs));
    if let Some(p) = target {
        field!("dryRun", &!restored);
        field!("profile", &p.profile);
        if restored {
            field!("restored", &true);
        }
    }
    map.end().safe("E_OUTPUT")?;
    writeln!(out).safe("E_OUTPUT")
}

#[cfg(test)]
mod tests {
    use super::*;
    use privatale_core::documents::{Entry, Replica};

    #[test]
    fn backup_validates_known_module_schemas_including_trashed_records() {
        let id = [1; 16];
        let replica = Replica {
            device_id: [2; 16],
            peer_id: 3,
        };
        let entry = || {
            Entry::create(
                id,
                1,
                replica,
                crate::profile::BUDGET,
                1,
                "2026-01-01",
                "sample",
            )
            .unwrap()
        };
        let doc = |module: &str| Document {
            module: module.into(),
            id,
            epoch: 1,
            size: 0,
        };
        let mut contact = entry();
        assert!(valid_module_document(&doc("journal"), &contact));
        assert!(!valid_module_document(&doc("contacts"), &contact));
        assert!(!valid_module_document(&doc("finance"), &contact));
        contact
            .append_module_values(&[(
                &crate::hex(&id),
                r#"{"field":"name","value":"sample","replaces":[]}"#,
            )])
            .unwrap();
        contact.mark_deleted(2).unwrap();
        assert!(valid_module_document(&doc("contacts"), &contact));
        assert!(!valid_module_document(&doc("finance"), &contact));

        let mut account = entry();
        account
            .append_module_values(&[
                (
                    "header",
                    r#"{"kind":"account","unit":{"currency":"EUR","scale":2}}"#,
                ),
                (
                    &crate::hex(&id),
                    r#"{"parents":[],"value":"sample account"}"#,
                ),
            ])
            .unwrap();
        assert!(valid_module_document(&doc("finance"), &account));
        assert!(!valid_module_document(&doc("contacts"), &account));
    }
}
