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
//! Re-enable a paused fixture locally or recreate a released one from its receipt.
use super::*;
use crate::sync_v1::client::{Client, Exchange};
use privatale_core::native_store::VerifiedRelease;

fn require_progress<E: Exchange>(
    client: &mut Client<E>,
    proof: &VerifiedRelease,
    owner: [u8; 16],
) -> Result<()> {
    let stream = client.stream_id();
    if !proof.matches_stream(owner, client.device(), stream) {
        return Err("E_RESTORE_REQUIRED");
    }
    let progress = client
        .stream_progress()
        .map_err(crate::account::sync_error)?
        .ok_or("E_MODULES_UNSUPPORTED")?;
    match progress.get(&stream) {
        Some(&seq) if seq == proof.progress().1 => Ok(()),
        Some(&seq) if seq > proof.progress().1 => Err("E_RELEASE_DEVICE_AHEAD"),
        _ => Err("E_RELEASE_PROGRESS"),
    }
}

// Only the agent's download subtree is disposable. A regular database or
// unrelated files at the staging path must survive an interrupted restore.
fn reset_download(stage: &std::path::Path) -> Result<()> {
    for entry in fs::read_dir(stage).safe("E_PATH")? {
        let entry = entry.safe("E_PATH")?;
        if entry.file_name() != "download" || !entry.file_type().safe("E_PATH")?.is_dir() {
            return Err("E_RESTORE_REQUIRED");
        }
    }
    let download = stage.join("download");
    if download.try_exists().safe("E_PATH")? {
        fs::remove_dir_all(download).safe("E_STORE")?;
    }
    Ok(())
}

pub(super) fn enable(label: &str, p: &Paths, c: &Config, a: &mut Active) -> Result<()> {
    let stream = privatale_core::stream_v1::module_id(a.keys.amk(), &c.owner, label);
    let Some(receipt) = a.store.release_receipt(stream).safe("E_STORE")? else {
        return module_store(p, c, a, label, true)?
            .set_sync_selected(true)
            .safe("E_STORE");
    };
    if receipt.remaining_manifest.is_some() {
        return Err("E_RELEASE_IN_PROGRESS");
    }
    refresh_format(p, c, a)?;
    let mut account = crate::account::load(p, c, &a.keys)?.ok_or("E_NO_ACCOUNT")?;
    if account.pending_recovery.is_some() {
        return Err("E_NOT_CONFIRMED");
    }
    let mut client = crate::account::client(
        &account.server,
        &account.ca_pem,
        &account.token,
        c.device,
        c.owner,
    )?;
    client.select_stream(Some(stream));
    let proof = receipt.proof;
    // After format validation: no key registration, upload, or local database
    // creation before checking this device's exact released position.
    require_progress(&mut client, &proof, c.owner)?;
    let parent = privatale_sync::secure::directory(&p.root().join("modules"))?;
    let live = parent.join(label);
    let key = c.module_dbkey(&a.keys, label);
    let stage = parent.join(format!(".rebuild-{}", crate::hex(proof.marker_mac())));
    if !live.try_exists().safe("E_PATH")? {
        // This receipt-specific scratch path only holds server downloads.
        // On failure the receipt still fences edits and retries start fresh.
        privatale_sync::secure::directory(&stage)?;
        reset_download(&stage)?;
        let scratch = stage.join("download");
        let result = (|| {
            let raw = Store::create(&scratch, &key, c.owner, c.device, *a.keys.marker(), BUDGET)
                .safe("E_STORE")?;
            raw.protect_memory().safe("E_MEMORY")?;
            let mut store = SyncStore::for_stream(raw, stream).safe("E_STORE")?;
            let media = crate::media::Media::open(&scratch)?;
            let (cursor, pushed) = proof.progress();
            crate::sync_engine::Engine {
                dir: &scratch,
                owner: c.owner,
                store: &mut store,
                amk: a.keys.amk(),
                ring: &mut a.ring,
                client: &mut client,
                now: now_ms()? / 1000,
                purge_trash: false,
                media: Some(&media),
            }
            .rebuild_released(cursor, pushed)
            .map_err(|err| match err {
                crate::sync_engine::Failure::Media => "E_RELEASE_FILE",
                crate::sync_engine::Failure::Sync(e) => crate::account::sync_error(e),
                _ => "E_RESTORE_REQUIRED",
            })?;
            if a.ring.changed {
                account.keys = a.ring.export();
                crate::account::save(p, c, &a.keys, &account)?;
                a.ring.changed = false;
            }
            store.seal_rebuild(&proof).safe("E_STORE")?;
            drop(store);
            require_progress(&mut client, &proof, c.owner)?;
            fs::File::open(scratch.join("media"))
                .and_then(|f| f.sync_all())
                .safe("E_STORE")?;
            fs::File::open(&scratch)
                .and_then(|f| f.sync_all())
                .safe("E_STORE")?;
            fs::rename(&scratch, &live).safe("E_STORE")
        })();
        if result.is_err() {
            reset_download(&stage)?;
            fs::remove_dir(&stage).safe("E_STORE")?;
        }
        result?;
    }
    // A crash after rename leaves the receipt intact. Only the replacement
    // stamped for that receipt can become writable, never an older copied DB.
    if stage.try_exists().safe("E_PATH")? {
        // After publication only an empty staging directory may be removed.
        fs::remove_dir(&stage).safe("E_RESTORE_REQUIRED")?;
    }
    fs::File::open(&parent)
        .and_then(|f| f.sync_all())
        .safe("E_STORE")?;
    let dir = privatale_sync::secure::directory(&live)?;
    let replacement = Store::open(&dir, &key, c.owner, c.device, *a.keys.marker(), BUDGET)
        .map_err(|error| crate::profile::store_error(error, "E_RESTORE_REQUIRED"))?;
    replacement.protect_memory().safe("E_MEMORY")?;
    a.store
        .activate_rebuild(&proof, &replacement)
        .safe("E_RESTORE_REQUIRED")
}
