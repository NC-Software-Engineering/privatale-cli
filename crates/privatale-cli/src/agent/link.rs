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
fn open_store(p: &Paths, c: &Config, k: &crate::secure::Keys) -> Result<SyncStore> {
    let raw = Store::open(
        &p.store(),
        &c.dbkey(k),
        c.owner,
        c.device,
        *k.marker(),
        BUDGET,
    )
    .safe("E_RESTORE_REQUIRED")?;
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
    if p.root().join("account.pte").try_exists().safe("E_FILE")? {
        let keys = PinnedKeys::new(keys)?;
        let existing = account::load(&p, c, &keys)?.ok_or("E_ACCOUNT")?;
        if r.op == "account-link-confirm" && p.root() != base.root() {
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
    let dbkey = c.dbkey(&keys);
    let marker = Zeroizing::new(*keys.marker());
    keys.migration_source()[..32].copy_from_slice(&*dbkey);
    keys.migration_source()[32..].copy_from_slice(&*marker);
    drop(dbkey);
    drop(marker);
    profile::unlock_into(&stage, &sc, &r.password, &mut keys)?;
    let mut sk = PinnedKeys::new(keys)?;
    let (dbkey, marker) = sk.migration_source().split_at(32);
    let raw = Store::open(
        &p.store(),
        dbkey.try_into().map_err(|_| "E_STORE")?,
        c.owner,
        c.device,
        marker.try_into().map_err(|_| "E_STORE")?,
        BUDGET,
    )
    .safe("E_RESTORE_REQUIRED")?;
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
    if pending.pending_recovery.is_some() {
        account::confirm(&stage, &sc, &sk, &r.code)?;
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
    profile::bind_candidate(&stage, &target, &tc)?;
    account::save(&target, &tc, &sk, &account)?;
    let ring = account.ring();
    ring.install(&mut dest, sk.amk())?;
    dest.set_sync_selected(false).safe("E_STORE")?;
    let old_media = crate::media::Media::open(&p.root())?;
    let new_media = crate::media::Media::open(&target.root())?;
    let (amk, version) = ring.current(sk.amk());
    dest.copy_offline_retirements(&source).safe("E_STORE")?;
    let mut after = None;
    loop {
        let page = source.offline_document_page(after).safe("E_STORE")?;
        let Some(last) = page.last().copied() else {
            break;
        };
        after = Some(last);
        for doc in page {
            let saved = source.load(doc).safe("E_STORE")?.ok_or("E_STORE")?;
            for (_, file) in saved.entry.attachments().safe("E_DOCUMENT")? {
                if !file.deleted || old_media.has(doc, file.blob_id) {
                    old_media.copy_for_owner(&new_media, c.owner, owner, doc, &file)?;
                }
            }
            let snapshot = saved.entry.snapshot().safe("E_DOCUMENT")?;
            dest.import_offline(&snapshot, saved.revision, amk, version)
                .safe("E_STORE")?;
            let copied = dest.load(doc).safe("E_STORE")?.ok_or("E_STORE")?;
            if copied.entry.markdown() != saved.entry.markdown()
                || copied.entry.entry_date().safe("E_DOCUMENT")?
                    != saved.entry.entry_date().safe("E_DOCUMENT")?
                || copied.entry.version() != saved.entry.version()
            {
                return Err("E_STORE");
            }
        }
    }
    drop(dest);
    drop(source);
    drop(pending);
    drop(remote);
    drop(ring);
    drop(account);
    drop(sk);
    // Reopen with the real vault binding before publishing any selector.
    profile::unlock(&target, &tc, &r.password)?;
    let backup = base.vault.join(format!("{}.offline-vault", base.profile));
    if !backup.try_exists().safe("E_FILE")? {
        secure::create(&backup, &secure::read(&base.vault_file())?)?;
    }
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
    Ok(Reply::success("linked".into()))
}
