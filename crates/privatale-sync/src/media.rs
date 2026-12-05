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
//! Attachment files (CONF-12, sync-v1 §7.1). Each file is a class-1 `PTM1`
//! stream sealed with its own random file key, which only the encrypted
//! record holds; the local copy is that ciphertext, never plaintext (LOC-01).
//!
//! Layout under the profile, one directory per record:
//! `media/<doc>/<blob>` the complete stream, `<blob>.up` an upload still due
//! (its ciphertext SHA-256), `<blob>.del` a server deletion still due (the
//! record is being purged), `<blob>.part`/`<blob>.new` unfinished work.
//! Streams are processed one 64 KiB record or one 4 MiB chunk at a time: the
//! agent's memory is locked, so no file is ever held whole.
use crate::{
    Result, Safe, secure,
    sync_v1::client::{Client, Exchange, Purpose, SyncError},
    sync_v1::wire::MAX_CHUNK_BYTES,
};
use privatale_core::{
    Sha256Stream,
    blob_v1::{self, Context, Encoder, Reader},
    native_store::{
        AttachmentOmission, Error as StoreError, PreparedReviewCopy, ReviewAttachment, ReviewBlob,
        SyncReview, SyncReviewChoice, SyncReviewResolution, SyncStore,
    },
    record::{AttachmentMetadata, DocumentId, FileKey},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// One record of the stream: nonce, 64 KiB of padded plaintext, tag.
const RECORD: usize = 24 + blob_v1::CHUNK + 16;
const HEADER: usize = 45;

/// An upload still due: the record, the blob and its ciphertext SHA-256.
pub struct Pending {
    pub doc: DocumentId,
    pub blob: [u8; 16],
    pub sha: [u8; 32],
}

/// A file sealed into the local media store, ready to be referenced.
pub struct Sealed {
    pub blob_id: [u8; 16],
    pub file_key: FileKey,
}

impl Sealed {
    fn fresh() -> Result<Self> {
        Ok(Self {
            blob_id: crate::uuid()?,
            file_key: FileKey::new(crate::random()?),
        })
    }
}

/// Why a download or export failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Fetch {
    /// The stream does not authenticate or has the wrong length.
    Crypto,
    /// The server has no such file (`404`/`410`): the record was purged.
    Missing,
    Sync(SyncError),
    Io(&'static str),
}

/// Why an upload failed: the server, or the local stream (missing, short).
#[derive(Debug, PartialEq, Eq)]
pub enum Upload {
    Sync(SyncError),
    Local,
}

impl From<SyncError> for Fetch {
    fn from(e: SyncError) -> Self {
        match e {
            SyncError::NotFound | SyncError::BlobDeleted => Fetch::Missing,
            e => Fetch::Sync(e),
        }
    }
}

fn review_store_error(e: StoreError) -> &'static str {
    match e {
        StoreError::StaleRevision => "E_STALE_REVISION",
        _ => "E_STORE",
    }
}

fn context(owner: [u8; 16], doc: DocumentId, blob: [u8; 16]) -> Context {
    Context::Media {
        owner_id: owner,
        doc_id: doc,
        blob_id: blob,
        format_version: 1,
    }
}

/// Ciphertext length of a `size`-byte file and its number of records.
fn stream_size(size: u64) -> Result<(u64, u64)> {
    let (_, records, total) = blob_v1::sizes(size).safe("E_LIMIT")?;
    Ok((total, records))
}

/// Read exactly `buf.len()` bytes; false when the input ended first.
fn fill(input: &mut impl Read, mut buf: &mut [u8]) -> Result<bool> {
    while !buf.is_empty() {
        match input.read(buf) {
            Ok(0) => return Ok(false),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("E_INPUT"),
        }
    }
    Ok(true)
}

fn create(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .safe("E_MEDIA")
}

fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir).safe("E_MEDIA")?.sync_all().safe("E_MEDIA")
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Decrypt a complete stream from `file` and require `finish`.
/// `consume` receives authenticated prefixes; callers discard output unless this
/// returns Ok (sync-v1 §7.1: verify before use).
fn open_stream(
    owner: [u8; 16],
    doc: DocumentId,
    m: &AttachmentMetadata,
    file: &mut File,
    mut consume: impl FnMut(&[u8]) -> std::result::Result<(), Fetch>,
) -> std::result::Result<(), Fetch> {
    let (total, records) = stream_size(m.size).map_err(|_| Fetch::Crypto)?;
    if file.metadata().map_err(|_| Fetch::Io("E_MEDIA"))?.len() != total {
        return Err(Fetch::Crypto);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|_| Fetch::Io("E_MEDIA"))?;
    let mut header = [0; HEADER];
    if !fill(file, &mut header).map_err(Fetch::Io)? {
        return Err(Fetch::Crypto);
    }
    let mut reader = Reader::new(
        context(owner, doc, m.blob_id),
        m.file_key.as_bytes(),
        &header,
    )
    .map_err(|_| Fetch::Crypto)?;
    let padded = total - HEADER as u64 - 40 * records;
    let mut buf = Zeroizing::new(vec![0; RECORD]);
    for i in 0..records {
        let len = 40 + (padded - i * blob_v1::CHUNK as u64).min(blob_v1::CHUNK as u64) as usize;
        if !fill(file, &mut buf[..len]).map_err(Fetch::Io)? {
            return Err(Fetch::Crypto);
        }
        let body = reader
            .authenticated_prefix(&buf[..len])
            .map_err(|_| Fetch::Crypto)?;
        consume(&body)?;
    }
    reader.finish().map_err(|_| Fetch::Crypto)
}

/// Explicit user decision when resolving a pending record transition.
#[derive(Clone, Copy)]
pub enum ReviewAction {
    AcceptRemote,
    KeepCopy,
    KeepCopyWithoutUnreadable,
}

// Only verification of the source can identify corruption. Output sealing
// can also return E_CRYPTO (e.g. on entropy failure) and must never be skipped.
enum ResealError {
    Corrupt,
    Other(&'static str),
}

impl From<&'static str> for ResealError {
    fn from(code: &'static str) -> Self {
        Self::Other(code)
    }
}

pub(crate) type FileInventory = std::collections::BTreeSet<(DocumentId, [u8; 16])>;

pub(crate) fn inventory_digest(files: &FileInventory) -> [u8; 32] {
    let mut hash = Sha256Stream::default();
    for (doc, blob) in files {
        hash.update(doc);
        hash.update(blob);
    }
    hash.finish()
}

pub struct Media {
    dir: PathBuf,
}

fn existing_media_file(path: &Path) -> Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => {
            secure::validate(&file)?;
            Ok(Some(file))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("E_MEDIA"),
    }
}

fn restore_omission_tag(
    amk: &[u8; 32],
    stream: [u8; 16],
    doc: DocumentId,
    blob: [u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut ids = [0; 48];
    ids[..16].copy_from_slice(&stream);
    ids[16..32].copy_from_slice(&doc);
    ids[32..].copy_from_slice(&blob);
    privatale_core::amk_v1::hkdf_key(amk, Some(&ids), b"privatale/restore/v1/omitted-media")
}

impl Media {
    /// `<profile root>/media`, created owner-only.
    pub fn open(root: &Path) -> Result<Self> {
        Ok(Self {
            dir: secure::directory(&root.join("media"))?,
        })
    }

    /// Inspect local ciphertext without creating a media repository or following record-directory links.
    pub fn existing(root: &Path) -> Result<Option<Self>> {
        let path = root.join("media");
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok(Some(Self {
                dir: secure::existing_directory(&path)?,
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err("E_MEDIA"),
        }
    }

    pub fn completed_blobs(&self) -> Result<std::collections::BTreeSet<(DocumentId, [u8; 16])>> {
        let mut inventory = std::collections::BTreeSet::new();
        for doc in self.docs()? {
            secure::existing_directory(&self.doc_dir(doc))?;
            for (blob, ext) in self.files(doc)? {
                if ext.is_empty() {
                    inventory.insert((doc, blob));
                }
            }
        }
        Ok(inventory)
    }

    fn doc_dir(&self, doc: DocumentId) -> PathBuf {
        self.dir.join(crate::hex(&doc))
    }

    fn path(&self, doc: DocumentId, blob: [u8; 16], ext: &str) -> PathBuf {
        let name = crate::hex(&blob);
        self.doc_dir(doc).join(if ext.is_empty() {
            name
        } else {
            format!("{name}.{ext}")
        })
    }

    /// Whether the complete stream is stored here.
    pub fn has(&self, doc: DocumentId, blob: [u8; 16]) -> bool {
        fs::symlink_metadata(self.path(doc, blob, "")).is_ok_and(|m| m.is_file())
    }

    /// Keep a local proof that the authenticated archive explicitly omitted
    /// this attachment. Account linking uses it only for genuine absence.
    pub fn record_restore_omission(
        &self,
        amk: &[u8; 32],
        stream: [u8; 16],
        doc: DocumentId,
        blob: [u8; 16],
    ) -> Result<()> {
        secure::directory(&self.doc_dir(doc))?;
        secure::create(
            &self.path(doc, blob, "omitted"),
            &*restore_omission_tag(amk, stream, doc, blob),
        )
    }

    pub fn declared_restore_omission(
        &self,
        amk: &[u8; 32],
        stream: [u8; 16],
        doc: DocumentId,
        blob: [u8; 16],
    ) -> Result<bool> {
        let dir = self.doc_dir(doc);
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err("E_MEDIA"),
            Ok(_) => secure::existing_directory(&dir)?,
        };
        let Some(mut proof) = existing_media_file(&self.path(doc, blob, "omitted"))? else {
            return Ok(false);
        };
        if proof.metadata().safe("E_MEDIA")?.len() != 32 {
            return Err("E_MEDIA");
        }
        let mut bytes = [0; 32];
        proof.read_exact(&mut bytes).safe("E_MEDIA")?;
        if bytes != *restore_omission_tag(amk, stream, doc, blob) {
            return Err("E_MEDIA");
        }
        Ok(self.open_backup_blob(doc, blob)?.is_none())
    }

    /// Open only the completed local ciphertext for a logical backup. Only
    /// absence means a missing attachment; malformed paths and I/O failures
    /// abort the backup even when missing attachments are allowed.
    pub fn open_backup_blob(
        &self,
        doc: DocumentId,
        blob: [u8; 16],
    ) -> Result<Option<privatale_core::native_store::BackupBlobFile>> {
        secure::existing_directory(&self.dir)?;
        let dir = self.doc_dir(doc);
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("E_MEDIA"),
            Ok(_) => {
                secure::existing_directory(&dir)?;
            }
        }
        let Some(file) = existing_media_file(&self.path(doc, blob, ""))? else {
            return Ok(None);
        };
        let sha256 = if let Some(mut marker) = existing_media_file(&self.path(doc, blob, "up"))? {
            if marker.metadata().safe("E_MEDIA")?.len() != 32 {
                return Err("E_MEDIA");
            }
            let mut digest = [0; 32];
            marker.read_exact(&mut digest).safe("E_MEDIA")?;
            Some(digest)
        } else {
            None
        };
        Ok(Some(privatale_core::native_store::BackupBlobFile {
            file,
            sha256,
        }))
    }

    /// Seal `size` bytes of `input` for record `doc` with a fresh blob id and
    /// file key. The stream is stored and marked for upload before the caller
    /// may reference it; a caller that fails to commit the reference calls
    /// [`Media::discard`].
    pub fn seal(
        &self,
        owner: [u8; 16],
        doc: DocumentId,
        input: &mut impl Read,
        size: u64,
    ) -> Result<Sealed> {
        self.seal_with(owner, doc, size, Sealed::fresh()?, |enc, records, emit| {
            let mut buf = Zeroizing::new(vec![0; blob_v1::CHUNK]);
            for _ in 0..records {
                let n = enc.next_body_len().safe("E_CRYPTO")?;
                if !fill(input, &mut buf[..n])? {
                    return Err("E_INPUT_CHANGED");
                }
                emit(&enc.next(&buf[..n]).safe("E_CRYPTO")?)?;
            }
            // The file must not have grown while it was read.
            if fill(input, &mut [0])? {
                return Err("E_INPUT_CHANGED");
            }
            Ok(())
        })
    }

    fn seal_with<E: From<&'static str>>(
        &self,
        owner: [u8; 16],
        doc: DocumentId,
        size: u64,
        identity: Sealed,
        produce: impl FnOnce(
            &mut Encoder,
            u64,
            &mut dyn FnMut(&[u8]) -> Result<()>,
        ) -> std::result::Result<(), E>,
    ) -> std::result::Result<Sealed, E> {
        let (total, records) = stream_size(size)?;
        let Sealed { blob_id, file_key } = identity;
        secure::directory(&self.doc_dir(doc))?;
        let part = self.path(doc, blob_id, "new");
        let mut out = create(&part)?;
        let result: std::result::Result<_, E> = (|| {
            let mut enc = Encoder::new(context(owner, doc, blob_id), file_key.as_bytes(), size)
                .safe("E_CRYPTO")?;
            let mut sha = Sha256Stream::default();
            let header = enc.header();
            sha.update(&header);
            out.write_all(&header).safe("E_MEDIA")?;
            produce(&mut enc, records, &mut |record| {
                sha.update(record);
                out.write_all(record).safe("E_MEDIA")
            })?;
            enc.finish().safe("E_CRYPTO")?;
            out.sync_all().safe("E_MEDIA")?;
            if out.metadata().safe("E_MEDIA")?.len() != total {
                return Err("E_MEDIA".into());
            }
            Ok(sha.finish())
        })();
        let sha = match result {
            Ok(sha) => sha,
            Err(e) => {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
        };
        // Upload marker first: a stream without one is never uploaded.
        if let Err(e) = secure::create(&self.path(doc, blob_id, "up"), &sha) {
            let _ = fs::remove_file(&part);
            return Err(e.into());
        }
        fs::rename(&part, self.path(doc, blob_id, "")).safe("E_MEDIA")?;
        sync_dir(&self.doc_dir(doc))?;
        sync_dir(&self.dir)?;
        Ok(Sealed { blob_id, file_key })
    }

    /// Copy an attachment to a fresh migration directory. Its metadata also
    /// occurs in the document history, so retain the reference and file key.
    pub fn copy_for_owner(
        &self,
        target: &Media,
        old_owner: [u8; 16],
        new_owner: [u8; 16],
        doc: DocumentId,
        m: &AttachmentMetadata,
    ) -> Result<()> {
        let mut source = secure::open(&self.path(doc, m.blob_id, ""))?;
        let path = target.path(doc, m.blob_id, "");
        if path.try_exists().safe("E_MEDIA")? {
            return Err("E_EXISTS");
        }
        let identity = Sealed {
            blob_id: m.blob_id,
            file_key: m.file_key.clone(),
        };
        let mut before = Sha256Stream::default();
        target.seal_with(new_owner, doc, m.size, identity, |enc, _, emit| {
            open_stream(old_owner, doc, m, &mut source, |body| {
                before.update(body);
                emit(&enc.next(body).map_err(|_| Fetch::Crypto)?).map_err(Fetch::Io)
            })
            .map_err(|_| "E_MEDIA")
        })?;
        let mut after = Sha256Stream::default();
        open_stream(new_owner, doc, m, &mut secure::open(&path)?, |body| {
            after.update(body);
            Ok(())
        })
        .map_err(|_| "E_MEDIA")?;
        if before.finish() != after.finish() {
            return Err("E_MEDIA");
        }
        Ok(())
    }

    /// Authenticate and reseal each record in memory. Never fetch a missing
    /// attachment and never publish a stream unless its source finished.
    fn reseal_local(
        &self,
        owner: [u8; 16],
        source: DocumentId,
        copy: DocumentId,
        m: &AttachmentMetadata,
    ) -> std::result::Result<Option<Sealed>, ResealError> {
        // Do not interpret a malformed media directory (such as a dangling
        // symlink) as an absent blob.
        match fs::symlink_metadata(self.doc_dir(source)) {
            Ok(m) if m.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            _ => return Err("E_MEDIA".into()),
        }
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(self.path(source, m.blob_id, ""))
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("E_MEDIA".into()),
        };
        if !file.metadata().safe("E_MEDIA")?.is_file() {
            return Err("E_MEDIA".into());
        }
        let sealed = self.seal_with(owner, copy, m.size, Sealed::fresh()?, |enc, _, emit| {
            open_stream(owner, source, m, &mut file, |body| {
                emit(&enc.next(body).map_err(|_| Fetch::Io("E_CRYPTO"))?).map_err(Fetch::Io)
            })
            .map_err(|e| match e {
                Fetch::Crypto => ResealError::Corrupt,
                Fetch::Io(code) => ResealError::Other(code),
                _ => ResealError::Other("E_MEDIA"),
            })
        })?;
        Ok(Some(sealed))
    }

    pub(crate) fn prepare_review_copy(
        &self,
        store: &SyncStore,
        owner: [u8; 16],
        review: SyncReview,
        now: u64,
        allow_corrupt: bool,
    ) -> Result<PreparedReviewCopy> {
        let mut failure = None;
        store
            .prepare_review_copy(review, now, |copy, m| {
                failure = Some(match self.reseal_local(owner, review.document, copy, m) {
                    Ok(Some(s)) => {
                        return Ok(ReviewAttachment::Resealed(ReviewBlob {
                            id: s.blob_id,
                            key: s.file_key,
                        }));
                    }
                    Ok(None) => return Ok(ReviewAttachment::Omitted(AttachmentOmission::Missing)),
                    Err(ResealError::Corrupt) if allow_corrupt => {
                        return Ok(ReviewAttachment::Omitted(AttachmentOmission::Corrupt));
                    }
                    Err(ResealError::Corrupt) => "E_CRYPTO",
                    Err(ResealError::Other(code)) => code,
                });
                Err(StoreError::Io)
            })
            .map_err(|e| failure.unwrap_or_else(|| review_store_error(e)))
    }

    /// Resolve a selected review using only this profile's local media.
    pub fn resolve_review(
        &self,
        store: &mut SyncStore,
        owner: [u8; 16],
        review: SyncReview,
        action: ReviewAction,
        (amk, version): (&[u8; 32], u32),
        now: u64,
    ) -> Result<SyncReviewResolution> {
        if store
            .sync_review(review.document)
            .map_err(review_store_error)?
            != Some(review)
        {
            return Err("E_STALE_REVISION");
        }
        let choice = match action {
            ReviewAction::AcceptRemote => SyncReviewChoice::AcceptRemote,
            ReviewAction::KeepCopy | ReviewAction::KeepCopyWithoutUnreadable => {
                SyncReviewChoice::KeepCopy(self.prepare_review_copy(
                    store,
                    owner,
                    review,
                    now,
                    matches!(action, ReviewAction::KeepCopyWithoutUnreadable),
                )?)
            }
        };
        if review.purge {
            // Include locally known references for which this device has no
            // file. The sync round releases them only after DB retirement.
            let blobs = store
                .attached_blobs(review.document)
                .map_err(review_store_error)?
                .ok_or("E_STALE_REVISION")?;
            self.note_purge(review.document, &blobs)?;
        }
        // On failure (or process interruption), the upload sweep clears
        // sealed blobs that did not acquire an owning record.
        store
            .resolve_sync_review(review, choice, amk, version, now)
            .map_err(review_store_error)
    }

    /// Forget a sealed stream that no record references (failed attach).
    pub fn discard(&self, doc: DocumentId, blob: [u8; 16]) {
        for ext in ["up", "", "new", "part", "omitted"] {
            let _ = fs::remove_file(self.path(doc, blob, ext));
        }
    }

    /// Record directories present here.
    fn docs(&self) -> Result<Vec<DocumentId>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir).safe("E_MEDIA")? {
            let e = e.safe("E_MEDIA")?;
            if let Some(doc) = e.file_name().to_str().and_then(parse_hex::<16>) {
                out.push(doc);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// (blob, extension) of every file in a record directory.
    fn files(&self, doc: DocumentId) -> Result<Vec<([u8; 16], String)>> {
        let mut out = Vec::new();
        for e in fs::read_dir(self.doc_dir(doc)).safe("E_MEDIA")? {
            let name = e.safe("E_MEDIA")?.file_name();
            let Some(name) = name.to_str() else { continue };
            let (stem, ext) = name.split_once('.').unwrap_or((name, ""));
            if let Some(blob) = parse_hex::<16>(stem) {
                out.push((blob, ext.to_owned()));
            }
        }
        out.sort();
        Ok(out)
    }

    /// Uploads still due.
    pub fn pending(&self) -> Result<Vec<Pending>> {
        let mut out = Vec::new();
        for doc in self.docs()? {
            for (blob, ext) in self.files(doc)? {
                if ext == "up" {
                    let sha = secure::read(&self.path(doc, blob, "up"))?;
                    out.push(Pending {
                        doc,
                        blob,
                        sha: sha.as_slice().try_into().safe("E_MEDIA")?,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Any staging, upload or delete marker is unfinished local work.
    pub(crate) fn settled_files(&self) -> Result<Option<FileInventory>> {
        let mut files = std::collections::BTreeSet::new();
        // The upload sweep ignores unrelated names. Here an unknown path is
        // locally retained data whose recoverability we cannot establish.
        for dir in fs::read_dir(&self.dir).safe("E_MEDIA")? {
            let dir = dir.safe("E_MEDIA")?;
            let Some(doc) = dir.file_name().to_str().and_then(parse_hex::<16>) else {
                return Ok(None);
            };
            if !dir.file_type().safe("E_MEDIA")?.is_dir() {
                return Ok(None);
            }
            for entry in fs::read_dir(dir.path()).safe("E_MEDIA")? {
                let entry = entry.safe("E_MEDIA")?;
                let Some(blob) = entry.file_name().to_str().and_then(parse_hex::<16>) else {
                    return Ok(None);
                };
                if !entry.file_type().safe("E_MEDIA")?.is_file() || !files.insert((doc, blob)) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(files))
    }

    /// Sorted fixed-width document/blob pairs, retained only during physical cleanup.
    pub fn release_manifest(&self) -> Result<Option<Vec<u8>>> {
        Ok(self.settled_files()?.map(|files| {
            let mut bytes = Vec::with_capacity(files.len() * 32);
            for (doc, blob) in files {
                bytes.extend(doc);
                bytes.extend(blob);
            }
            bytes
        }))
    }

    pub fn release_inventory(&self) -> std::result::Result<Option<[u8; 32]>, StoreError> {
        Ok(self
            .settled_files()
            .map_err(|_| StoreError::Io)?
            .as_ref()
            .map(inventory_digest))
    }

    /// A repeated start can create an empty staging entry. Only commit
    /// confirms that the server actually holds the matching ciphertext.
    pub(crate) fn confirm_file<E: Exchange>(
        &self,
        client: &mut Client<E>,
        doc: DocumentId,
        meta: &AttachmentMetadata,
    ) -> Result<()> {
        let mut file = secure::open(&self.path(doc, meta.blob_id, "")).safe("E_RELEASE_FILE")?;
        let (size, _) = stream_size(meta.size)?;
        if file.metadata().safe("E_RELEASE_FILE")?.len() != size {
            return Err("E_RELEASE_FILE");
        }
        let mut sha = Sha256Stream::default();
        let mut buf = vec![0; blob_v1::CHUNK];
        let mut remaining = size;
        while remaining > 0 {
            let n = remaining.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..n]).safe("E_RELEASE_FILE")?;
            sha.update(&buf[..n]);
            remaining -= n as u64;
        }
        client
            .start_blob(
                meta.blob_id,
                Purpose::Media,
                size,
                size.div_ceil(MAX_CHUNK_BYTES as u64),
                &sha.finish(),
            )
            .safe("E_RELEASE_FILE")?;
        client.commit_blob(meta.blob_id).safe("E_RELEASE_FILE")
    }

    /// Upload and commit one stream (§7: before any item that references
    /// it), one chunk at a time, then drop its marker. A blob the server
    /// already deleted (its record was purged elsewhere) only loses the marker.
    pub fn upload<E: Exchange>(
        &self,
        client: &mut Client<E>,
        doc: DocumentId,
        blob: [u8; 16],
        sha: [u8; 32],
    ) -> std::result::Result<(), Upload> {
        let mut file = File::open(self.path(doc, blob, "")).map_err(|_| Upload::Local)?;
        let total = file.metadata().map_err(|_| Upload::Local)?.len();
        let count = total.div_ceil(MAX_CHUNK_BYTES as u64);
        let mut buf = vec![0; MAX_CHUNK_BYTES];
        // An upload left unfinished for a day expires (STO-09): start again once.
        let mut restarted = false;
        let result = 'upload: loop {
            if let Err(e) = client.start_blob(blob, Purpose::Media, total, count, &sha) {
                break 'upload Err(e);
            }
            file.seek(SeekFrom::Start(0)).map_err(|_| Upload::Local)?;
            for n in 0..count {
                let len = (total - n * MAX_CHUNK_BYTES as u64).min(MAX_CHUNK_BYTES as u64) as usize;
                if !fill(&mut file, &mut buf[..len]).map_err(|_| Upload::Local)? {
                    return Err(Upload::Local);
                }
                match client.put_chunk(blob, n, &buf[..len]) {
                    Ok(()) => {}
                    Err(SyncError::NotFound) if !restarted => {
                        restarted = true;
                        continue 'upload;
                    }
                    Err(e) => break 'upload Err(e),
                }
            }
            match client.commit_blob(blob) {
                Err(SyncError::NotFound) if !restarted => restarted = true,
                other => break 'upload other,
            }
        };
        match result {
            Ok(()) | Err(SyncError::BlobDeleted) => {
                fs::remove_file(self.path(doc, blob, "up")).map_err(|_| Upload::Local)
            }
            Err(e) => Err(Upload::Sync(e)),
        }
    }

    /// Before a local purge: every attachment of the record (`blobs`) gets
    /// its blob deleted once the purge marker is on the server (§7.1).
    pub fn note_purge(&self, doc: DocumentId, blobs: &[[u8; 16]]) -> Result<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        secure::directory(&self.doc_dir(doc))?;
        for &blob in blobs {
            let marker = self.path(doc, blob, "del");
            if fs::symlink_metadata(&marker).is_err() {
                secure::create(&marker, &[])?;
            }
        }
        sync_dir(&self.dir)
    }

    /// Records with local media that this store has retired (purged).
    pub fn retired(
        &self,
        store: &privatale_core::native_store::SyncStore,
    ) -> Result<Vec<DocumentId>> {
        let mut out = Vec::new();
        for doc in self.docs()? {
            if store.is_retired(doc).safe("E_STORE")? {
                out.push(doc);
            }
        }
        Ok(out)
    }

    /// Only for a locally retired document that has never been synchronized.
    pub fn discard_retired_local(&self, doc: DocumentId) -> Result<()> {
        match fs::remove_dir_all(self.doc_dir(doc)) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err("E_MEDIA"),
        }
    }

    /// Delete on the server every blob of a purged record known here, then
    /// the local directory. Returns how many blobs were named.
    pub fn release<E: Exchange>(
        &self,
        client: &mut Client<E>,
        doc: DocumentId,
    ) -> std::result::Result<u64, SyncError> {
        let mut blobs: Vec<[u8; 16]> = self
            .files(doc)
            .map_err(|_| SyncError::Protocol)?
            .into_iter()
            .map(|(b, _)| b)
            .collect();
        blobs.dedup();
        for blob in &blobs {
            match client.delete_blob(*blob) {
                Ok(()) | Err(SyncError::NotFound) | Err(SyncError::BlobDeleted) => {}
                Err(e) => return Err(e),
            }
        }
        fs::remove_dir_all(self.doc_dir(doc)).map_err(|_| SyncError::Protocol)?;
        Ok(blobs.len() as u64)
    }

    /// Decrypt an attachment into `out`, downloading and verifying its
    /// stream first when it is not stored here. A downloaded stream is kept
    /// only after it decrypted completely.
    pub fn export<E: Exchange>(
        &self,
        owner: [u8; 16],
        doc: DocumentId,
        m: &AttachmentMetadata,
        client: Option<&mut Client<E>>,
        out: &mut dyn Write,
    ) -> std::result::Result<(), Fetch> {
        let full = self.path(doc, m.blob_id, "");
        if let Ok(mut file) = File::open(&full) {
            return open_stream(owner, doc, m, &mut file, |body| {
                out.write_all(body).map_err(|_| Fetch::Io("E_OUTPUT"))
            });
        }
        let client = client.ok_or(Fetch::Io("E_NO_ACCOUNT"))?;
        let (total, _) = stream_size(m.size).map_err(|_| Fetch::Crypto)?;
        secure::directory(&self.doc_dir(doc)).map_err(Fetch::Io)?;
        let part = self.path(doc, m.blob_id, "part");
        let _ = fs::remove_file(&part);
        let mut file = create(&part).map_err(Fetch::Io)?;
        let result = (|| {
            for n in 0..total.div_ceil(MAX_CHUNK_BYTES as u64) {
                let chunk = client.get_chunk(m.blob_id, n)?;
                let len = (total - n * MAX_CHUNK_BYTES as u64).min(MAX_CHUNK_BYTES as u64);
                // Every chunk has its exact size (§7).
                if chunk.len() as u64 != len {
                    return Err(Fetch::Crypto);
                }
                file.write_all(&chunk).map_err(|_| Fetch::Io("E_MEDIA"))?;
            }
            file.sync_all().map_err(|_| Fetch::Io("E_MEDIA"))?;
            open_stream(owner, doc, m, &mut file, |body| {
                out.write_all(body).map_err(|_| Fetch::Io("E_OUTPUT"))
            })
        })();
        match result {
            Ok(()) => {
                fs::rename(&part, &full).map_err(|_| Fetch::Io("E_MEDIA"))?;
                sync_dir(&self.doc_dir(doc)).map_err(Fetch::Io)
            }
            Err(e) => {
                let _ = fs::remove_file(&part);
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_authenticates_both_copies_and_retains_the_attachment_reference() {
        let root = std::env::temp_dir().join(crate::hex(&crate::uuid().unwrap()));
        let old = Media::open(&root.join("old")).unwrap();
        let new = Media::open(&root.join("new")).unwrap();
        let photo = vec![0xa5; blob_v1::CHUNK + 17];
        let doc = [3; 16];
        let sealed = old
            .seal([1; 16], doc, &mut photo.as_slice(), photo.len() as u64)
            .unwrap();
        let meta = AttachmentMetadata {
            file_name: None,
            id: [4; 16],
            blob_id: sealed.blob_id,
            mime: "image/jpeg".into(),
            size: photo.len() as u64,
            created_at: 123,
            caption: "photo".into(),
            file_key: sealed.file_key,
            deleted: false,
        };
        assert!(
            old.copy_for_owner(&new, [9; 16], [2; 16], doc, &meta)
                .is_err()
        );
        assert!(!new.has(doc, meta.blob_id));
        old.copy_for_owner(&new, [1; 16], [2; 16], doc, &meta)
            .unwrap();
        let a = old.path(doc, meta.blob_id, "");
        let b = new.path(doc, meta.blob_id, "");
        assert_ne!(fs::read(&a).unwrap(), fs::read(&b).unwrap());
        for (owner, path) in [([1; 16], a), ([2; 16], b)] {
            let mut actual = vec![];
            open_stream(owner, doc, &meta, &mut File::open(path).unwrap(), |bytes| {
                actual.extend_from_slice(bytes);
                Ok(())
            })
            .unwrap();
            assert_eq!(actual, photo);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_opener_distinguishes_absence_from_unsafe_media() {
        let root = std::env::temp_dir().join(crate::hex(&crate::uuid().unwrap()));
        let media = Media::open(&root).unwrap();
        let doc = [13; 16];
        assert!(media.open_backup_blob(doc, [2; 16]).unwrap().is_none());
        let sealed = media
            .seal([4; 16], doc, &mut b"sample".as_slice(), 6)
            .unwrap();
        let mut opened = media
            .open_backup_blob(doc, sealed.blob_id)
            .unwrap()
            .unwrap();
        let mut bytes = vec![];
        opened.file.read_to_end(&mut bytes).unwrap();
        assert_eq!(opened.sha256, Some(privatale_core::sha256(&bytes)));
        fs::remove_file(media.path(doc, sealed.blob_id, "up")).unwrap();
        assert!(
            media
                .open_backup_blob(doc, sealed.blob_id)
                .unwrap()
                .unwrap()
                .sha256
                .is_none()
        );
        let dangling = media.path(doc, [2; 16], "");
        std::os::unix::fs::symlink(media.dir.join("absent"), dangling).unwrap();
        assert!(media.open_backup_blob(doc, [2; 16]).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn stream_sizes_follow_the_blob_profile() {
        // 0 bytes still makes one 256-byte padded record.
        assert_eq!(stream_size(0).unwrap(), (45 + 256 + 40, 1));
        let (total, records) = stream_size(9 << 20).unwrap();
        assert_eq!(records, (total - 45).div_ceil(RECORD as u64));
        assert!(stream_size(blob_v1::MAX_BODY + 1).is_err());
    }
}
