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
//! Prepare beside the offline profile and switch one durable vault selector.
use super::*;
use crate::{
    account,
    sync_v1::wire::{b64_decode, uuid_string},
};
use privatale_core::amk_v1;
use zeroize::Zeroizing;

fn scoped(base: &Paths, id: &str) -> Result<Paths> {
    crate::id(id)?;
    Ok(Paths {
        data: base.root().join(format!(".link-{id}")),
        vault: base.vault.join(format!(".link-{id}")),
        ..base.clone()
    })
}
fn fresh(base: &Paths) -> Result<(String, Paths)> {
    let id = crate::hex(&crate::uuid()?);
    let p = scoped(base, &id)?;
    secure::directory(&p.root())?;
    secure::directory(&p.vault)?;
    Ok((id, p))
}
fn draft(base: &Paths) -> std::path::PathBuf {
    base.vault.join(format!("{}.link-pending", base.profile))
}
pub(crate) fn effective(base: &Paths) -> Result<Paths> {
    if !base.vault_file().try_exists().safe("E_FILE")? {
        return Ok(base.clone());
    }
    let bytes = secure::read(&base.vault_file())?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).safe("E_RESTORE_REQUIRED")?;
    if let Some(id) = v.get("activeGeneration") {
        let p = scoped(base, id.as_str().ok_or("E_RESTORE_REQUIRED")?)?;
        if !p.config().try_exists().safe("E_FILE")? {
            return Err("E_RESTORE_REQUIRED");
        }
        return Ok(p);
    }
    Ok(base.clone())
}
// Called with the profile writer lease after authenticating the published
// generation. Keep the base directory and its writer.lock in place.
pub(super) fn retire_offline(base: &Paths, active: &Paths) -> Result<()> {
    if active.data == base.data {
        return Ok(());
    }
    let root = base.root();
    // Make the selector durable before deleting anything, also on a retry
    // following an earlier rename whose directory fsync failed.
    fs::File::open(&base.vault)
        .and_then(|f| f.sync_all())
        .safe("E_FILE")?;
    fn remove(path: &std::path::Path, directory: bool) -> Result<()> {
        let result = if directory {
            fs::remove_dir_all(path)
        } else {
            fs::remove_file(path)
        };
        match result {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("E_LINK_CLEANUP"),
        }
    }
    for entry in fs::read_dir(&root).safe("E_PATH")? {
        let entry = entry.safe("E_PATH")?;
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|n| n.strip_prefix(".link-")) else {
            continue;
        };
        if crate::id(id).is_err() || entry.path() == active.data {
            continue;
        }
        let stale = scoped(base, id)?;
        if stale.vault.try_exists().safe("E_PATH")? {
            privatale_sync::secure::existing_directory(&stale.vault)?;
            remove(&stale.vault_file(), false)?;
            fs::remove_dir(&stale.vault).safe("E_LINK_CLEANUP")?;
        }
        fs::File::open(&base.vault)
            .and_then(|f| f.sync_all())
            .safe("E_FILE")?;
        remove(&stale.data, true)?;
    }
    for name in ["store", "modules", "media"] {
        remove(&root.join(name), true)?;
    }
    for path in [
        base.config(),
        root.join("recovery.pte"),
        root.join("format-floor.pte"),
        base.vault.join(format!("{}.offline-vault", base.profile)),
        draft(base),
    ] {
        remove(&path, false)?;
    }
    for dir in [&root, &base.vault] {
        fs::File::open(dir)
            .and_then(|f| f.sync_all())
            .safe("E_FILE")?;
    }
    Ok(())
}

fn open_store(p: &Paths, c: &Config, k: &crate::secure::Keys) -> Result<SyncStore> {
    let raw = Store::open(
        &p.store(),
        &c.dbkey(k),
        c.owner,
        c.device,
        *k.marker(),
        BUDGET,
    )
    .map_err(|error| profile::store_error(error, "E_RESTORE_REQUIRED"))?;
    raw.protect_memory().safe("E_MEMORY")?;
    SyncStore::new(raw).safe("E_STORE")
}

fn prove(
    owner: [u8; 16],
    root: &crate::sync_v1::wire::Envelope,
    code: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let id = crate::sync_v1::wire::parse_uuid(&root.envelope_id).map_err(|_| "E_SYNC_PROTOCOL")?;
    if root.recipient_id != uuid_string(&id)
        || root.key_version != 1
        || root.recipient_type != "recovery"
    {
        return Err("E_ACCOUNT_CONFLICT");
    }
    amk_v1::recovery_open(
        &account::recovery_context(owner, id),
        &*account::parse_code(code)?,
        &b64_decode(&root.ciphertext).map_err(|_| "E_SYNC_PROTOCOL")?,
    )
    .safe("E_RECOVERY_CODE")
}

pub(super) fn run(
    base: &Paths,
    cfg: &mut Option<Config>,
    active: &mut Option<Active>,
    r: &Request,
) -> Result<Reply> {
    let p = effective(base)?;
    let c = cfg.as_ref().ok_or("E_PROFILE")?;
    *active = None;
    let mut keys = profile::unlock(&p, c, &r.password)?;
    let source_floor = profile::format_floor(&p, c, &keys)?;
    privatale_sync::account_format::writable(source_floor)?;
    if p.root().join("account.pte").try_exists().safe("E_FILE")? {
        let keys = PinnedKeys::new(keys)?;
        let existing = account::load(&p, c, &keys)?.ok_or("E_ACCOUNT")?;
        if r.op == "account-link-confirm" && p.root() != base.root() {
            account::check_format(&p, c, &keys, &existing, 0)?;
            let mut remote = account::client(
                &existing.server,
                &existing.ca_pem,
                &existing.token,
                c.device,
                c.owner,
            )?;
            let (owner, root) = remote.enrollment().map_err(account::sync_error)?;
            if owner != c.owner
                || *prove(owner, &root.ok_or("E_ACCOUNT_CONFLICT")?, &r.code)? != *keys.amk()
            {
                return Err("E_ACCOUNT_CONFLICT");
            }
            if !p.root().join("recovery.pte").try_exists().safe("E_FILE")? {
                profile::add_recovery(&p, c, &keys, &r.code)?;
            }
            retire_offline(base, &p)?;
            return Ok(Reply::success("linked".into()));
        }
        return Err("E_ACCOUNT_EXISTS");
    }
    if p.root() != base.root() {
        return Err("E_RESTORE_REQUIRED");
    }
    if r.op == "account-link" {
        {
            let pinned = PinnedKeys::new(keys)?;
            let mut source = open_store(&p, c, &pinned)?;
            if !source.keep_local().safe("E_STORE")? {
                return Err("E_ACCOUNT_CONFLICT");
            }
        }
        let mut remote = account::client(&r.server, &r.ca, &r.token, c.device, [0; 16])?;
        let (owner, root) = remote.enrollment().map_err(account::sync_error)?;
        drop(remote);
        if owner == c.owner {
            return Err("E_RESTORE_SAME_ACCOUNT");
        }
        if let Some(ref root) = root {
            prove(owner, root, &r.code)?;
        } else if !r.code.is_empty() {
            return Err("E_RECOVERY_CODE");
        }
        if draft(base).try_exists().safe("E_FILE")? {
            let bytes = secure::read(&draft(base))?;
            let prior = scoped(base, std::str::from_utf8(&bytes).safe("E_PROFILE")?)?;
            let old = Config::read(&prior)?;
            let k = PinnedKeys::new(profile::unlock(&prior, &old, &r.password)?)?;
            let a = account::load(&prior, &old, &k)?.ok_or("E_ACCOUNT")?;
            if old.owner != owner
                || a.server != r.server
                || root
                    .as_ref()
                    .is_some_and(|e| e.envelope_id != uuid_string(&a.recovery_envelope))
            {
                return Err("E_ACCOUNT_CONFLICT");
            }
            if old.owner == owner && a.server == r.server && a.ca_pem == r.ca && a.token == r.token
            {
                if let Some(secret) = a.pending_recovery.as_ref()
                    && root.is_none()
                {
                    return Ok(Reply::success(account::format_code(secret).to_string()));
                }
                if let Some(ref root) = root
                    && root.envelope_id == uuid_string(&a.recovery_envelope)
                {
                    return Ok(Reply::success("prepared".into()));
                }
            }
        }
        let (id, stage) = fresh(base)?;
        let result = if root.is_some() {
            account::join(
                &stage,
                c.headless,
                &r.password,
                &r.server,
                &r.ca,
                &r.token,
                &r.code,
            )?;
            "prepared".into()
        } else {
            account::create_for_owner(
                &stage,
                c.headless,
                &r.password,
                &r.server,
                &r.ca,
                &r.token,
                owner,
                crate::uuid()?,
            )?
            .to_string()
        };
        secure::replace(&draft(base), id.as_bytes())?;
        return Ok(Reply::success(result));
    }
    let bytes = secure::read(&draft(base))?;
    let stage = scoped(base, std::str::from_utf8(&bytes).safe("E_PROFILE")?)?;
    let sc = Config::read(&stage)?;
    keys.preserve_link_source();
    profile::unlock_into(&stage, &sc, &r.password, &mut keys)?;
    let sk = PinnedKeys::new(keys)?;
    let (old_amk, marker) = sk.link_source();
    let dbkey =
        privatale_core::native_store::local_profile::journal_db_key(old_amk, &c.owner, &c.store_id);
    let raw = Store::open(&p.store(), &dbkey, c.owner, c.device, *marker, BUDGET)
        .map_err(|error| profile::store_error(error, "E_RESTORE_REQUIRED"))?;
    drop(dbkey);
    raw.protect_memory().safe("E_MEMORY")?;
    let mut source = SyncStore::new(raw).safe("E_STORE")?;
    if !source.keep_local().safe("E_STORE")? {
        return Err("E_ACCOUNT_CONFLICT");
    }

    let pending = account::load(&stage, &sc, &sk)?.ok_or("E_ACCOUNT")?;
    let mut remote = account::client(
        &pending.server,
        &pending.ca_pem,
        &pending.token,
        sc.device,
        sc.owner,
    )?;
    let (owner, root) = remote.enrollment().map_err(account::sync_error)?;
    if owner == c.owner {
        return Err("E_RESTORE_SAME_ACCOUNT");
    }
    if owner != sc.owner {
        return Err("E_ACCOUNT_CONFLICT");
    }
    if let Some(root) = root {
        if root.envelope_id != uuid_string(&pending.recovery_envelope)
            || *prove(owner, &root, &r.code)? != *sk.amk()
        {
            return Err("E_ACCOUNT_CONFLICT");
        }
    } else if pending.pending_recovery.is_none() {
        return Err("E_ACCOUNT_CONFLICT");
    }
    // Check compatibility before enrollment writes. For a fresh owner publish
    // the source minimum only after confirming the recovery root.
    account::check_format_on(&stage, &sc, &sk, &mut remote, &mut pending.ring(), 0)?;
    drop(remote);
    if pending.pending_recovery.is_some() {
        account::confirm(&stage, &sc, &sk, &r.code)?;
    }
    if !stage
        .root()
        .join("recovery.pte")
        .try_exists()
        .safe("E_FILE")?
    {
        profile::add_recovery(&stage, &sc, &sk, &r.code)?;
    }
    let account = account::load(&stage, &sc, &sk)?.ok_or("E_ACCOUNT")?;
    let (id, target) = fresh(base)?;
    let tc = sc;
    let raw = Store::create(
        &target.store(),
        &tc.dbkey(&sk),
        owner,
        tc.device,
        *sk.marker(),
        BUDGET,
    )
    .safe("E_STORE")?;
    raw.protect_memory().safe("E_MEMORY")?;
    let mut dest = SyncStore::new(raw).safe("E_STORE")?;
    dest.mark_account().safe("E_STORE")?;
    profile::bind_candidate(&stage, &target, &tc, &sk)?;
    account::save(&target, &tc, &sk, &account)?;
    let ring = account.ring();
    ring.install(&mut dest, sk.amk())?;
    dest.migrate_journal(&tc.dbkey(&sk), sk.amk())
        .map_err(|e| profile::store_error(e, "E_STORE"))?;
    privatale_core::native_store::discard_migration_backup(&target.store())
        .map_err(|e| profile::store_error(e, "E_STORE"))?;
    dest.set_sync_selected(false).safe("E_STORE")?;
    let owners = (c.owner, owner);
    copy_documents(
        &source,
        &mut dest,
        &p.root(),
        &target.root(),
        owners,
        old_amk,
        ring.current(sk.amk()),
    )?;
    drop(dest);
    drop(source);
    for label in privatale_core::stream_v1::modules() {
        let old_dir = p.root().join("modules").join(label);
        match old_dir.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(meta) if meta.is_dir() => (),
            _ => return Err("E_PATH"),
        }
        let old_dir = privatale_sync::secure::existing_directory(&old_dir)?;
        let old_stream = privatale_core::stream_v1::module_id(old_amk, &c.owner, label);
        let raw = Store::open(
            &old_dir,
            &c.module_dbkey_for_amk(old_amk, label),
            c.owner,
            c.device,
            *marker,
            BUDGET,
        )
        .map_err(|error| profile::store_error(error, "E_RESTORE_REQUIRED"))?;
        raw.protect_memory().safe("E_MEMORY")?;
        let mut source = SyncStore::for_stream(raw, old_stream).safe("E_STORE")?;
        if !source.keep_local().safe("E_STORE")? {
            return Err("E_ACCOUNT_CONFLICT");
        }
        let new_dir =
            privatale_sync::secure::directory(&target.root().join("modules"))?.join(label);
        let raw = Store::create(
            &new_dir,
            &tc.module_dbkey(&sk, label),
            owner,
            tc.device,
            *sk.marker(),
            BUDGET,
        )
        .safe("E_STORE")?;
        raw.protect_memory().safe("E_MEMORY")?;
        let stream = privatale_core::stream_v1::module_id(sk.amk(), &owner, label);
        let mut dest = SyncStore::for_stream(raw, stream).safe("E_STORE")?;
        dest.mark_account().safe("E_STORE")?;
        ring.install(&mut dest, sk.amk())?;
        dest.set_sync_selected(false).safe("E_STORE")?;
        copy_documents(
            &source,
            &mut dest,
            &old_dir,
            &new_dir,
            owners,
            old_amk,
            ring.current(sk.amk()),
        )?;
        fs::File::open(&new_dir)
            .and_then(|dir| dir.sync_all())
            .safe("E_FILE")?;
    }
    let module_root = target.root().join("modules");
    if module_root.try_exists().safe("E_PATH")? {
        fs::File::open(module_root)
            .and_then(|dir| dir.sync_all())
            .safe("E_FILE")?;
    }
    account::check_format(
        &target,
        &tc,
        &sk,
        &account,
        privatale_core::operations::migration::link_floor(source_floor),
    )?;
    drop(pending);
    drop(ring);
    drop(account);
    drop(sk);
    // Reopen with the real vault binding before publishing any selector.
    profile::unlock(&target, &tc, &r.password)?;
    for dir in [
        &target.store(),
        &target.root(),
        &target.data,
        &base.root(),
        &target.vault,
        &base.vault,
    ] {
        fs::File::open(dir)
            .and_then(|f| f.sync_all())
            .safe("E_FILE")?;
    }
    secure::replace(
        &base.vault_file(),
        &serde_json::to_vec(&serde_json::json!({"activeGeneration":id})).safe("E_PROFILE")?,
    )?;
    *cfg = Some(tc);
    retire_offline(base, &target)?;
    Ok(Reply::success("linked".into()))
}

fn copy_documents(
    source: &SyncStore,
    dest: &mut SyncStore,
    old_dir: &std::path::Path,
    new_dir: &std::path::Path,
    owners: ([u8; 16], [u8; 16]),
    old_amk: &[u8; 32],
    key: (&[u8; 32], u32),
) -> Result<()> {
    let (source_owner, target_owner) = owners;
    let (amk, version) = key;
    let old_media = crate::media::Media::open(old_dir)?;
    let new_media = crate::media::Media::open(new_dir)?;
    dest.copy_offline_retirements(source).safe("E_STORE")?;
    let mut after = None;
    loop {
        let page = source.offline_document_page(after).safe("E_STORE")?;
        let Some(last) = page.last().copied() else {
            break;
        };
        after = Some(last);
        for doc in page {
            let saved = source.load(doc).safe("E_STORE")?.ok_or("E_STORE")?;
            let mut copied_blobs =
                std::collections::BTreeMap::<_, (_, privatale_core::record::FileKey)>::new();
            for (_, file) in saved.entry.attachments().safe("E_DOCUMENT")? {
                if file.deleted && !old_media.has(doc, file.blob_id) {
                    continue;
                }
                if let Some((size, key)) = copied_blobs.get(&file.blob_id) {
                    if *size != file.size || file.file_key.as_bytes() != key.as_bytes() {
                        return Err("E_MEDIA");
                    }
                    continue;
                }
                copied_blobs.insert(file.blob_id, (file.size, file.file_key.clone()));
                if !old_media.declared_restore_omission(
                    old_amk,
                    source.stream_id(),
                    doc,
                    file.blob_id,
                )? {
                    old_media.copy_for_owner(&new_media, source_owner, target_owner, doc, &file)?;
                }
            }
            let snapshot = saved.entry.snapshot().safe("E_DOCUMENT")?;
            dest.import_offline(&snapshot, saved.revision, amk, version)
                .safe("E_STORE")?;
            let copied = dest.load(doc).safe("E_STORE")?.ok_or("E_STORE")?;
            if copied.entry.markdown() != saved.entry.markdown()
                || copied.entry.kind().safe("E_DOCUMENT")?
                    != saved.entry.kind().safe("E_DOCUMENT")?
                || copied.entry.version() != saved.entry.version()
            {
                return Err("E_STORE");
            }
        }
    }
    Ok(())
}
