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
//! Logical backups use a single agent connection through publication. The agent
//! keeps its descriptor so the vault receipt refers to the inode actually linked.
use super::*;
use privatale_core::{Sha256Stream, backup_v1, native_store::SqlBackupSource};
use std::{
    collections::BTreeMap,
    io::{self, Seek, Write},
};

struct ArchiveWriter<'a> {
    out: &'a fs::File,
    digest: Sha256Stream,
}

impl Write for ArchiveWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if stopping() {
            return Err(io::Error::other("agent stopping"));
        }
        let n = self.out.write(bytes)?;
        self.digest.update(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

fn write(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    r: &Request,
    out: &fs::File,
) -> Result<profile::BackupReceipt> {
    let (code_id, keys) = profile::backup_keys(p, c, &a.keys)?;
    if a.store
        .backup_history_pending(a.keys.amk())
        .safe("E_STORE")?
    {
        return Err("E_BACKUP_PENDING_HISTORY");
    }
    let root = p.root();
    let module_root = root.join("modules");
    match fs::symlink_metadata(&module_root) {
        Ok(_) => {
            privatale_sync::secure::existing_directory(&module_root)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("E_PATH"),
    }
    let mut modules = BTreeMap::new();
    for label in privatale_core::stream_v1::modules() {
        match module_store(p, c, a, label, false) {
            Ok(mut store) => {
                a.ring.install(&mut store, a.keys.amk())?;
                if store.backup_history_pending(a.keys.amk()).safe("E_STORE")? {
                    return Err("E_BACKUP_PENDING_HISTORY");
                }
                modules.insert(label, store);
            }
            Err("E_MODULE_RELEASED") => {}
            Err("E_NOT_FOUND") => {
                // A dangling symlink is not an uninstalled module.
                if !matches!(fs::symlink_metadata(root.join("modules").join(label)), Err(e) if e.kind() == io::ErrorKind::NotFound)
                {
                    return Err("E_PATH");
                }
            }
            Err(code) => return Err(code),
        }
    }
    let created_at = (now_ms()? / 1000) as i64;
    let mut missing = false;
    let mut source = SqlBackupSource::new(
        &mut a.store,
        modules.iter_mut().map(|(&name, store)| (name, store)),
        created_at,
        |label, doc, blob| {
            if r.no_attachments {
                return Ok(None);
            }
            let dir = if label == "journal" {
                root.clone()
            } else {
                root.join("modules").join(label)
            };
            let file = crate::media::Media::open(&dir)
                .and_then(|media| media.open_backup_blob(doc, blob))
                .map_err(|_| backup_v1::Error::Source)?;
            if file.is_none() && !r.allow_missing {
                missing = true;
                return Err(backup_v1::Error::Source);
            }
            Ok(file)
        },
    )
    .safe("E_BACKUP_SOURCE")?;
    let mut writer = ArchiveWriter {
        out,
        digest: Sha256Stream::default(),
    };
    let encoded = backup_v1::encode_native(&mut writer, &mut source, &code_id, &keys);
    drop(source);
    encoded.map_err(|e| match e {
        _ if missing => "E_MEDIA_MISSING",
        backup_v1::Error::Io(_) => "E_FILE",
        _ => "E_BACKUP_SOURCE",
    })?;
    out.sync_all().safe("E_FILE")?;
    Ok(profile::BackupReceipt {
        created_at,
        id: writer.digest.finish(),
    })
}

pub(super) fn serve(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    r: &Request,
    fd: Option<OwnedFd>,
    socket: &mut UnixStream,
) -> Result<Reply> {
    let mut out = passed_file(fd, true)?;
    let metadata = out.metadata().safe("E_FILE")?;
    // SAFETY: F_GETFL reads flags on this owned, live descriptor.
    let flags = unsafe { libc::fcntl(out.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || flags & libc::O_TMPFILE != libc::O_TMPFILE
        || out.stream_position().safe("E_FILE")? != 0
        || metadata.uid() != secure::uid()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err("E_FILE");
    }
    let receipt = write(p, c, a, r, &out)?;
    wire::send(socket, &Reply::success("ready".into()))?;
    // The final link alone does not establish that fsync of its directory
    // succeeded. Only a positive acknowledgment for this same inode commits
    // the receipt. Keep the previous success on disconnect or timeout.
    let ack = wire::recv_deadline::<bool>(socket, Instant::now() + Duration::from_secs(10));
    if !matches!(ack, Ok((true, None))) || out.metadata().safe("E_FILE")?.nlink() == 0 {
        return Err("E_BACKUP_PUBLICATION");
    }
    profile::save_backup(p, c, &a.keys, &receipt).map_err(|_| "E_BACKUP_RECEIPT")?;
    a.last = Instant::now();
    Ok(Reply::success(
        serde_json::json!({
            "createdAt":receipt.created_at, "backupId":crate::hex(&receipt.id),
        })
        .to_string(),
    ))
}

pub(crate) fn create_backup(
    p: &Paths,
    file: &fs::File,
    no_attachments: bool,
    allow_missing: bool,
    publish: impl FnOnce() -> Result<()>,
) -> Result<Reply> {
    let mut socket = connect(p)?;
    socket
        .set_read_timeout(Some(Duration::from_secs(3600)))
        .safe("E_IPC")?;
    let mut req = Request::new("backup-create");
    req.no_attachments = no_attachments;
    req.allow_missing = allow_missing;
    wire::send_with_fd(&mut socket, &req, file.as_fd())?;
    let ready: Reply = wire::recv(&mut socket)?;
    if ready.version != 1 {
        return Err("E_PROTOCOL");
    }
    if !ready.ok {
        return Ok(ready);
    }
    if ready.body != "ready" {
        return Err("E_PROTOCOL");
    }
    let published = publish();
    let sent = wire::send(&mut socket, &published.is_ok());
    published?;
    // The user's destination has been durably linked. An interrupted final
    // exchange cannot establish whether the vault receipt was committed.
    sent.map_err(|_| "E_BACKUP_RECEIPT")?;
    let reply: Reply = wire::recv(&mut socket).map_err(|_| "E_BACKUP_RECEIPT")?;
    if reply.version != 1 {
        return Err("E_PROTOCOL");
    }
    Ok(reply)
}
