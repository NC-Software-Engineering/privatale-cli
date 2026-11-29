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
//! Synthetic device acceptance entry point over the shared journal store.
use super::*;
use privatale_core::{
    amk_v1,
    documents::{AttachmentSpec, Budget, Entry, FileKey},
    native_store::{SyncStore, local_profile::LocalProfileIdentity},
};

const DATE: &str = "2026-11-26";
const TEXT: &str = "Синтетична снимка в офлайн дневник";
const PHOTO: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 8, 0, 0, 0, 8, 8, 0, 0,
    0, 0, 225, 100, 225, 87, 0, 0, 0, 20, 73, 68, 65, 84, 120, 156, 99, 96, 80, 112, 72, 104, 88,
    112, 224, 1, 3, 101, 12, 0, 198, 117, 28, 1, 90, 100, 182, 250, 0, 0, 0, 0, 73, 69, 78, 68,
    174, 66, 96, 130,
];
const BUDGET: Budget = Budget {
    encoded_bytes: 1_000_000,
    text_bytes: 100_000,
};

fn random_id() -> Result<[u8; 16], Code> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| "E_CRYPTO")?;
    Ok(id)
}

fn journal(root: &Path, amk: &[u8; 32], create: bool) -> Result<bool, Code> {
    let identity = root.join("profile.id");
    if create {
        let mut public = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&identity)
            .map_err(|_| "E_EXISTS")?;
        for _ in 0..3 {
            public.write_all(&random_id()?).map_err(|_| "E_IO")?;
        }
        public.sync_all().map_err(|_| "E_IO")?;
    }
    let ids: [u8; 48] = fs::read(identity)
        .map_err(|_| "E_IO")?
        .try_into()
        .map_err(|_| "E_FORMAT")?;
    let profile = LocalProfileIdentity {
        owner: ids[..16].try_into().unwrap(),
        device: ids[16..32].try_into().unwrap(),
        store_id: ids[32..].try_into().unwrap(),
    };
    let marker = amk_v1::hkdf_key(amk, Some(&ids), b"privatale/android/local-marker/v1");
    let path = root.join("store");
    let mut store = if create {
        profile.create(&path, amk, *marker, BUDGET)
    } else {
        profile.open(&path, amk, *marker, BUDGET)
    }
    .map_err(|_| "E_STATE")?;
    let media = root.join("media");
    if create {
        let doc = random_id()?;
        let mut entry =
            Entry::create(doc, 1, store.replica(), BUDGET, 1, DATE, TEXT).map_err(|_| "E_STATE")?;
        let blob = random_id()?;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| "E_CRYPTO")?;
        let dir = media.join(hex(&doc));
        fs::create_dir_all(&dir).map_err(|_| "E_IO")?;
        let name = hex(&blob);
        let ctx = Context::Media {
            owner_id: profile.owner,
            doc_id: doc,
            blob_id: blob,
            format_version: 1,
        };
        let mut stream = Writer::begin(&key, ctx, &name, PHOTO.len() as u64, &dir)?;
        stream.write(PHOTO)?;
        stream.finish()?;
        let spec = AttachmentSpec {
            id: random_id()?,
            blob_id: blob,
            mime: "image/png".into(),
            size: PHOTO.len() as u64,
            created_at: 1,
            caption: String::new(),
            file_key: FileKey::new(*key),
        };
        let result = entry
            .add_attachment(&spec)
            .map_err(|_| "E_STATE")
            .and_then(|_| {
                store
                    .local_commit(&entry, None, amk, 1)
                    .map_err(|_| "E_STATE")
            });
        if let Err(err) = result {
            fs::remove_file(dir.join(name)).map_err(|_| "E_IO")?;
            return Err(err);
        }
    } else {
        let mut found = 0;
        let mut after = None;
        loop {
            let page = store.offline_document_page(after).map_err(|_| "E_STATE")?;
            if page.is_empty() {
                break;
            }
            after = page.last().copied();
            for id in page {
                let row = store.load(id).map_err(|_| "E_STATE")?.ok_or("E_STATE")?;
                if row.entry.entry_date().map_err(|_| "E_FORMAT")? != DATE {
                    continue;
                }
                if row.entry.markdown() != TEXT {
                    return Err("E_FORMAT");
                }
                let files = row.entry.attachments().map_err(|_| "E_FORMAT")?;
                if files.len() != 1 {
                    return Err("E_FORMAT");
                }
                let file = files.values().next().unwrap();
                if file.deleted || file.mime != "image/png" || file.size != PHOTO.len() as u64 {
                    return Err("E_FORMAT");
                }
                let ctx = Context::Media {
                    owner_id: profile.owner,
                    doc_id: id,
                    blob_id: file.blob_id,
                    format_version: 1,
                };
                let mut remaining = PHOTO;
                let (size, hash) = verify_bytes(
                    file.file_key.as_bytes(),
                    ctx,
                    &hex(&file.blob_id),
                    &media.join(hex(&id)),
                    |plain| {
                        remaining = remaining.strip_prefix(plain).ok_or("E_FORMAT")?;
                        Ok(())
                    },
                )?;
                if !remaining.is_empty()
                    || size != PHOTO.len() as u64
                    || hash != privatale_core::sha256(PHOTO)
                {
                    return Err("E_CRYPTO");
                }
                found += 1;
            }
        }
        if found != 1 {
            return Err("E_STATE");
        }
    }
    Ok(SyncStore::scheduled_waits(Some(&store)))
}

/// # Safety
/// The arguments belong to this JNI call and the 32-byte direct buffer stays live.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_JournalActivity_round(
    env: Env,
    _: JObject,
    root: JObject,
    amk: JObject,
    create: u8,
) -> u8 {
    unsafe {
        call(env, 0, || {
            let path = directory(env, root)?;
            let key = key32(direct(env, amk, 32, true)?);
            journal(&path, &key, create != 0).map(u8::from)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reopen_journal_photo_by_date() {
        let p = std::env::temp_dir().join(hex(&random_id().unwrap()));
        fs::create_dir(&p).unwrap();
        let key = [9; 32];
        assert!(journal(&p, &key, true).unwrap());
        assert!(journal(&p, &key, false).unwrap());
        assert!(journal(&p, &[3; 32], false).is_err());
        fs::remove_dir_all(p).unwrap();
    }
}
