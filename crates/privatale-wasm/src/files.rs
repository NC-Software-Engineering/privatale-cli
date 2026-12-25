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
use privatale_core::web_store::Upload;
use privatale_core::{
    Sha256Stream,
    blob_v1::{self, Encoder},
    documents::{AttachmentSpec, FileKey},
};
use privatale_sync::{
    media_stream,
    sync_v1::{client::Purpose, wire::MAX_CHUNK_BYTES},
};
use std::io::{self, Read, Write};

#[link(wasm_import_module = "./host.mjs")]
unsafe extern "C" {
    fn file_io(mode: u32, offset: f64, ptr: *mut u8, len: usize) -> i32;
    fn cache_io(action: u32, key: *const u8, n: u32, ptr: *mut u8, len: usize) -> i32;
}

pub struct Output;
impl Write for Output {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: the Worker copies the input slice before suspending.
        if unsafe { file_io(1, 0., buf.as_ptr().cast_mut(), buf.len()) } != 0 {
            return Err(io::Error::other("write"));
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn cache(action: u32, key: Id, n: u32, buf: &mut [u8]) -> Result<usize> {
    // SAFETY: cache_io is synchronous, does not retain pointers and checks capacity.
    let size = unsafe { cache_io(action, key.as_ptr(), n, buf.as_mut_ptr(), buf.len()) };
    usize::try_from(size).map_err(|_| Code::STORE)
}
pub struct Download<'a> {
    pub client: &'a mut Client<Browser>,
    pub blob: Id,
    pub total: u64,
    pub offset: u64,
    pub data: Vec<u8>,
}
impl Read for Download<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.total || out.is_empty() {
            return Ok(0);
        }
        let n = (self.offset / MAX_CHUNK_BYTES as u64) as u32;
        let at = (self.offset % MAX_CHUNK_BYTES as u64) as usize;
        if at == 0 {
            let expected = (self.total - self.offset).min(MAX_CHUNK_BYTES as u64) as usize;
            self.data.resize(expected, 0);
            let err = || io::Error::other("media");
            if cache(8, self.blob, n, &mut self.data).unwrap_or(0) != expected
                && cache(3, self.blob, n, &mut self.data).unwrap_or(0) != expected
            {
                self.data = self
                    .client
                    .get_chunk(self.blob, n.into())
                    .map_err(|_| err())?;
                if self.data.len() != expected {
                    return Err(err());
                }
                let _ = cache(2, self.blob, n, &mut self.data);
            }
        }
        let count = out.len().min(self.data.len() - at);
        out[..count].copy_from_slice(&self.data[at..at + count]);
        self.offset += count as u64;
        Ok(count)
    }
}
fn stage(owner: Id, doc: Id, spec: &AttachmentSpec) -> Result<Upload> {
    let mut chunks = Vec::new();
    let blob = spec.blob_id;
    let (_, count, total) = blob_v1::sizes(spec.size).map_err(|_| "E_LIMIT")?;
    let mut entropy = |b: &mut [u8]| Browser.fill(b);
    let mut enc = Encoder::new_with_entropy(
        media_stream::context(owner, doc, blob),
        spec.file_key.as_bytes(),
        spec.size,
        &mut entropy,
    )
    .map_err(|_| "E_CRYPTO")?;
    let mut hash = Sha256Stream::default();
    let mut chunk = enc.header().to_vec();
    let mut offset = 0u64;
    let mut n = 0;
    for _ in 0..count {
        let len = enc.next_body_len().map_err(|_| "E_CRYPTO")?;
        let mut bytes = Zeroizing::new(vec![0; len]);
        // SAFETY: file_io fills exactly len bytes in this live allocation before returning.
        if unsafe { file_io(0, offset as f64, bytes.as_mut_ptr(), len) } != 0 {
            return Err("E_FILE".into());
        }
        offset += len as u64;
        chunk.extend(
            enc.next_with_entropy(&bytes, &mut entropy)
                .map_err(|_| "E_CRYPTO")?,
        );
        if chunk.len() >= MAX_CHUNK_BYTES {
            hash.update(&chunk[..MAX_CHUNK_BYTES]);
            chunks.push(privatale_core::sha256(&chunk[..MAX_CHUNK_BYTES]));
            cache(7, blob, n, &mut chunk[..MAX_CHUNK_BYTES])?;
            chunk.drain(..MAX_CHUNK_BYTES);
            n += 1;
        }
    }
    enc.finish().map_err(|_| "E_CRYPTO")?;
    if !chunk.is_empty() {
        hash.update(&chunk);
        chunks.push(privatale_core::sha256(&chunk));
        cache(7, blob, n, &mut chunk)?;
    }
    Ok(Upload {
        document: doc,
        attachment: spec.id,
        blob,
        total,
        digest: hash.finish(),
        chunks,
    })
}

pub fn drain(s: &mut WebStore, c: &mut Client<Browser>) -> Result<()> {
    for pending in s.uploads() {
        if pending.chunks.len() as u64 != pending.total.div_ceil(MAX_CHUNK_BYTES as u64) {
            return Err("E_MEDIA".into());
        }
        let blob = pending.blob;
        let mut chunk = vec![0; MAX_CHUNK_BYTES];
        c.start_blob(
            blob,
            Purpose::Media,
            pending.total,
            pending.chunks.len() as u64,
            &pending.digest,
        )
        .map_err(remote)?;
        for (i, digest) in pending.chunks.iter().enumerate() {
            let len = cache(8, blob, i as u32, &mut chunk)?;
            if len == 0 || &privatale_core::sha256(&chunk[..len]) != digest {
                return Err("E_MEDIA".into());
            }
            c.put_chunk(blob, i as u64, &chunk[..len]).map_err(remote)?;
        }
        c.commit_blob(blob).map_err(remote)?;
        // A lost response or failed local CAS retries the identical blob.
        s.complete_upload(blob).map_err(j::store_code)?;
        let _ = cache(9, blob, 0, &mut []);
    }
    Ok(())
}

pub fn media(cmd: &str, v: &V, s: &mut WebStore, k: Key, c: &mut Client<Browser>) -> Result<V> {
    if cmd == "media-cache" {
        let limit = u32::try_from(number(v, "bytes")?).map_err(|_| Code::USAGE)?;
        cache(5, [0; 16], limit, &mut [])?;
        return Ok(json!(true));
    }
    let id = op::parse_id(req(v, "id")?)?;
    let mut row = s
        .load(id)
        .map_err(|_| Code::STORE)?
        .ok_or(Code::NOT_FOUND)?;
    row = j::entry_only(row)?;
    if cmd == "attachment-add" {
        if row.entry.is_deleted().map_err(|_| Code::DOCUMENT)? {
            return Err(Code::DELETED);
        }
        let rev = number(v, "revision")?;
        if row.revision != rev {
            return Err(Code::STALE_REVISION);
        }
        let spec = AttachmentSpec {
            id: Browser.new_id()?,
            blob_id: Browser.new_id()?,
            mime: req(v, "mime")?.into(),
            size: number(v, "size")?,
            created_at: Browser.now_ms()? / 1000,
            caption: optional(v, "caption")?.unwrap_or("").into(),
            file_key: FileKey::new(*random()?),
        };
        let preview: Option<Vec<u8>> =
            serde_json::from_value(v["preview"].clone()).map_err(|_| Code::USAGE)?;
        row.entry
            .add_with_preview(&spec, optional(v, "name")?, preview.as_deref())
            .map_err(|_| Code::DOCUMENT)?;
        // No network side effects until both the local record and its
        // upload descriptor are durable. Reclaim failed staging on next open.
        if s.uploads().iter().any(|u| u.blob == spec.blob_id) {
            return Err("E_STORE".into());
        }
        let pending = stage(s.account_id(), id, &spec).inspect_err(|_| {
            let _ = cache(9, spec.blob_id, 0, &mut []);
        })?;
        if let Err(e) = s.attach_local(&row.entry, rev, k, pending) {
            let _ = cache(9, spec.blob_id, 0, &mut []);
            return Err(j::store_code(e));
        }
        // Success means durable local acceptance. Explicit sync reports
        // transport failures and retries any outstanding uploads.
        let _ = drain(s, c);
        return Ok(json!(op::format_id(&spec.id)));
    }
    row.entry
        .plaintext_export()
        .map_err(|_| Code::ENCRYPTED_ONLY)?;
    if cmd == "attachment-list" {
        let mut files = vec![];
        for (aid, m) in row.entry.attachments().map_err(|_| Code::DOCUMENT)? {
            if !m.deleted {
                files.push(json!({"id":op::format_id(&aid),"size":m.size,"mime":m.mime,"name":m.file_name,"caption":m.caption,"preview":row.entry.attachment_preview(aid).map_err(|_|Code::DOCUMENT)?.is_some()}));
            }
        }
        return Ok(V::Array(files));
    }
    let aid = op::parse_id(req(v, "attachment")?)?;
    let m = row
        .entry
        .attachment(aid)
        .map_err(|_| Code::DOCUMENT)?
        .ok_or(Code::NOT_FOUND)?;
    if m.deleted {
        return Err(Code::DELETED);
    }
    if cmd == "attachment-preview" {
        let bytes = row
            .entry
            .attachment_preview(aid)
            .map_err(|_| Code::DOCUMENT)?
            .ok_or(Code::NOT_FOUND)?;
        Output.write_all(&bytes).map_err(|_| "E_FILE")?;
    } else {
        let (_, _, total) = blob_v1::sizes(m.size).map_err(|_| "E_LIMIT")?;
        let mut input = Download {
            client: c,
            blob: m.blob_id,
            total,
            offset: 0,
            data: vec![],
        };
        media_stream::read(
            s.account_id(),
            id,
            &m,
            &mut input,
            |_| {
                let _ = cache(6, m.blob_id, 0, &mut []);
                Code::from("E_MEDIA")
            },
            |b| Output.write_all(b).map_err(|_| "E_FILE".into()),
        )?;
    }
    Ok(json!(true))
}

use privatale_core::{
    backup_v1,
    operations::{backup, export},
    stream_v1::{CONTACTS, FINANCE, JOURNAL, TAGS},
};
struct CheckedMedia<R>(R, Id);
impl<R: Read> Read for CheckedMedia<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.0.read(out).inspect_err(|_| {
            let _ = cache(6, self.1, 0, &mut []);
        })
    }
}
struct ArchiveMedia<'a>(Id, &'a mut Client<Browser>);
impl backup::Media for ArchiveMedia<'_> {
    fn open(
        &mut self,
        doc: Id,
        m: &privatale_core::record::AttachmentMetadata,
    ) -> std::result::Result<Box<dyn Read + '_>, backup_v1::Error> {
        let err = |_| {
            let _ = cache(6, m.blob_id, 0, &mut []);
            backup_v1::Error::Source
        };
        let total = blob_v1::sizes(m.size)
            .map_err(|_| backup_v1::Error::Source)?
            .2;
        let input = Download {
            client: self.1,
            blob: m.blob_id,
            total,
            offset: 0,
            data: vec![],
        };
        Ok(Box::new(CheckedMedia(
            media_stream::Verified::new(input, self.0, doc, m).map_err(err)?,
            m.blob_id,
        )))
    }
}
pub fn archive(cmd: &str, v: &V, s: &mut WebStore, c: &mut Client<Browser>) -> Result<V> {
    for label in [TAGS, FINANCE, CONTACTS] {
        s.with_module(label, Rc::new(Disk(label)), Box::new(Browser), |_| Ok(()))?;
    }
    let stores = [
        (JOURNAL, &*s),
        (CONTACTS, s.cached_module(CONTACTS)?),
        (FINANCE, s.cached_module(FINANCE)?),
        (TAGS, s.cached_module(TAGS)?),
    ];
    let mut out = io::BufWriter::with_capacity(65536, Output);
    if cmd == "backup" {
        let p = load()?.ok_or("E_NO_ACCOUNT")?;
        let code = req(v, "code")?;
        vault::verify_recovery(&p.sealed, p.owner, code, &mut Browser)
            .map_err(|_| "E_RECOVERY_CODE")?;
        let keys =
            privatale_core::recovery_v1::writer_keys(&*account::parse_code(code)?, &p.envelope)
                .map_err(|_| "E_RECOVERY_CODE")?;
        let mut view = backup::View {
            owner: s.account_id(),
            created_at: (Browser.now_ms()? / 1000) as i64,
            stores: &stores,
            media: ArchiveMedia(s.account_id(), c),
        };
        backup::encode(&mut out, &mut view, &p.envelope, &keys, &mut |b| {
            Browser.fill(b)
        })
        .map_err(|_| "E_BACKUP")?;
    } else {
        if v["confirmed"] != true {
            return Err("E_CONFIRM_REQUIRED".into());
        }
        let filters = if let Some(f) = v.get("filters") {
            serde_json::from_value(f.clone()).map_err(|_| Code::USAGE)?
        } else {
            Default::default()
        };
        export::single(
            &mut out,
            s,
            &stores[1..],
            &filters,
            v["includeSensitive"] == true,
        )
        .map_err(|_| "E_EXPORT")?;
    }
    out.flush().map_err(|_| "E_FILE")?;
    Ok(json!(true))
}
