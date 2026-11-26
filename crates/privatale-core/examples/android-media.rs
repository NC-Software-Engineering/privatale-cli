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

//! JNI binding for the Android media test host, not a product ABI.
//!
//! Seals one photo or audio stream straight into a `blob_v1` media file in an
//! app-private directory, one 64 KiB record at a time, so no plaintext file
//! ever exists; and authenticates a sealed file end to end. Java side:
//! `com.privatale.mediatest.MediaVault`. Keys, ids and bodies arrive in
//! direct `ByteBuffer`s; failures are thrown as `IllegalStateException` with a
//! fixed code, never a value. Sessions are ids in a table, never raw pointers
//! handed to Java. The same library runs in a desktop JVM for local checks.
//!
//! Files: `<dir>/<blob hex>` is a complete stream; `<blob hex>.part` is an
//! unfinished one (ciphertext only), removed on failure and by `sweep`.
#![cfg(any(target_os = "linux", target_os = "android"))]

use privatale_core::{
    Sha256Stream,
    blob_v1::{self, CHUNK, Context, Encoder, Reader},
};
use std::{
    ffi::{CStr, c_char, c_void},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicI64, Ordering},
    },
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "native-store")]
#[path = "support/android_journal.rs"]
mod journal;

type Code = &'static str;
type JObject = *mut c_void;
/// `JNIEnv*`: a pointer to the JNI function table pointer.
type Env = *mut *const *const c_void;

/// Indices in the JNI function table (JNI specification, "JNI Functions").
mod index {
    pub const GET_VERSION: usize = 4;
    pub const FIND_CLASS: usize = 6;
    pub const THROW_NEW: usize = 14;
    pub const GET_STRING_UTF_CHARS: usize = 169;
    pub const RELEASE_STRING_UTF_CHARS: usize = 170;
    pub const EXCEPTION_CHECK: usize = 228;
    pub const GET_DIRECT_BUFFER_ADDRESS: usize = 230;
    pub const GET_DIRECT_BUFFER_CAPACITY: usize = 231;
}

/// JNI 1.6, the lowest version with every function used here.
const JNI_VERSION: i32 = 0x0001_0006;
const MAX_SESSIONS: usize = 8;

/// The function at `index` of the table, as `F`.
///
/// # Safety
/// `env` is the `JNIEnv*` of the current call and `F` is the exact C
/// signature of that JNI function.
unsafe fn function<F: Copy>(env: Env, index: usize) -> F {
    // SAFETY: the caller guarantees a live table and the matching signature.
    unsafe {
        let entry = *(*env).add(index);
        std::mem::transmute_copy(&entry)
    }
}

/// Throws `IllegalStateException(code)` unless an exception is pending.
///
/// # Safety
/// `env` is the `JNIEnv*` of the current call.
unsafe fn throw(env: Env, code: Code) {
    type Check = unsafe extern "system" fn(Env) -> u8;
    type Find = unsafe extern "system" fn(Env, *const c_char) -> JObject;
    type Throw = unsafe extern "system" fn(Env, JObject, *const c_char) -> i32;
    // SAFETY: indices and signatures follow the JNI specification.
    unsafe {
        if function::<Check>(env, index::EXCEPTION_CHECK)(env) != 0 {
            return;
        }
        let class = function::<Find>(env, index::FIND_CLASS)(
            env,
            c"java/lang/IllegalStateException".as_ptr(),
        );
        if class.is_null() {
            return; // FindClass left its own exception pending.
        }
        let message = match code {
            "E_ARG" => c"E_ARG",
            "E_EXISTS" => c"E_EXISTS",
            "E_LENGTH" => c"E_LENGTH",
            "E_CRYPTO" => c"E_CRYPTO",
            "E_FORMAT" => c"E_FORMAT",
            "E_IO" => c"E_IO",
            "E_STATE" => c"E_STATE",
            _ => c"E_PANIC",
        };
        function::<Throw>(env, index::THROW_NEW)(env, class, message.as_ptr());
    }
}

/// Runs `body`; a failure or panic becomes a Java exception and `fallback`.
///
/// # Safety
/// `env` is the `JNIEnv*` of the current call.
unsafe fn call<T>(env: Env, fallback: T, body: impl FnOnce() -> Result<T, Code>) -> T {
    type Version = unsafe extern "system" fn(Env) -> i32;
    // SAFETY: GetVersion is valid for any JNIEnv.
    if env.is_null() || unsafe { function::<Version>(env, index::GET_VERSION)(env) } < JNI_VERSION {
        return fallback;
    }
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(value)) => value,
        Ok(Err(code)) => {
            // SAFETY: as above.
            unsafe { throw(env, code) };
            fallback
        }
        Err(_) => {
            // SAFETY: as above.
            unsafe { throw(env, "E_PANIC") };
            fallback
        }
    }
}

/// Address and capacity of a direct `ByteBuffer`, which must hold exactly
/// `len` bytes when `exact`, at least `len` otherwise.
///
/// # Safety
/// `env` is the `JNIEnv*` of the current call and `buffer` a local reference.
unsafe fn raw_direct(
    env: Env,
    buffer: JObject,
    len: usize,
    exact: bool,
) -> Result<(*mut u8, usize), Code> {
    type Address = unsafe extern "system" fn(Env, JObject) -> *mut c_void;
    type Capacity = unsafe extern "system" fn(Env, JObject) -> i64;
    if buffer.is_null() {
        return Err("E_ARG");
    }
    // SAFETY: indices and signatures follow the JNI specification.
    let (address, capacity) = unsafe {
        (
            function::<Address>(env, index::GET_DIRECT_BUFFER_ADDRESS)(env, buffer),
            function::<Capacity>(env, index::GET_DIRECT_BUFFER_CAPACITY)(env, buffer),
        )
    };
    let capacity = usize::try_from(capacity).map_err(|_| "E_ARG")?;
    if address.is_null() || capacity < len || (exact && capacity != len) {
        return Err("E_ARG");
    }
    Ok((address.cast::<u8>(), capacity))
}

/// The bytes of a direct `ByteBuffer`, read only (inputs may share a buffer).
///
/// # Safety
/// As [`raw_direct`]; the buffer stays alive and is not written by other
/// threads while the slice is used.
unsafe fn direct<'a>(env: Env, buffer: JObject, len: usize, exact: bool) -> Result<&'a [u8], Code> {
    // SAFETY: the JVM guarantees `capacity` bytes at `address` for a direct buffer.
    unsafe {
        let (address, capacity) = raw_direct(env, buffer, len, exact)?;
        Ok(std::slice::from_raw_parts(address, capacity))
    }
}

/// An absolute, existing, non-symlink directory named by a Java string.
///
/// # Safety
/// `env` is the `JNIEnv*` of the current call and `text` a `jstring`.
unsafe fn directory(env: Env, text: JObject) -> Result<PathBuf, Code> {
    type Chars = unsafe extern "system" fn(Env, JObject, *mut u8) -> *const c_char;
    type Release = unsafe extern "system" fn(Env, JObject, *const c_char);
    if text.is_null() {
        return Err("E_ARG");
    }
    // SAFETY: indices and signatures follow the JNI specification; the chars
    // are copied before they are released.
    let path = unsafe {
        let chars =
            function::<Chars>(env, index::GET_STRING_UTF_CHARS)(env, text, std::ptr::null_mut());
        if chars.is_null() {
            return Err("E_ARG");
        }
        let owned = CStr::from_ptr(chars).to_str().map(str::to_owned);
        function::<Release>(env, index::RELEASE_STRING_UTF_CHARS)(env, text, chars);
        owned.map_err(|_| "E_ARG")?
    };
    let dir = PathBuf::from(path);
    let plain = dir.is_absolute()
        && dir.components().all(|c| {
            matches!(
                c,
                std::path::Component::RootDir | std::path::Component::Normal(_)
            )
        });
    let meta = fs::symlink_metadata(&dir).map_err(|_| "E_ARG")?;
    if !plain || !meta.is_dir() {
        return Err("E_ARG");
    }
    Ok(dir)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `ids` is owner | doc | blob (16 bytes each); the file is named after the blob.
fn context(ids: &[u8]) -> (Context, String) {
    let id = |i: usize| -> [u8; 16] { ids[16 * i..16 * (i + 1)].try_into().expect("48 bytes") };
    (
        Context::Media {
            owner_id: id(0),
            doc_id: id(1),
            blob_id: id(2),
            format_version: 1,
        },
        hex(&ids[32..48]),
    )
}

/// One stream being sealed.
struct Writer {
    file: File,
    dir: PathBuf,
    part: PathBuf,
    path: PathBuf,
    encoder: Encoder,
    /// Plaintext of the record being filled; zeroed after each record.
    buffer: Zeroizing<Vec<u8>>,
    filled: usize,
    written: u64,
    body: u64,
    records_left: u64,
    total: u64,
}

impl Writer {
    fn begin(
        key: &[u8; 32],
        context: Context,
        name: &str,
        body: u64,
        dir: &Path,
    ) -> Result<Self, Code> {
        let (_, records, total) = blob_v1::sizes(body).map_err(|_| "E_LENGTH")?;
        let encoder = Encoder::new(context, key, body).map_err(|_| "E_CRYPTO")?;
        let path = dir.join(name);
        let part = dir.join(format!("{name}.part"));
        if fs::symlink_metadata(&path).is_ok() {
            return Err("E_EXISTS");
        }
        // create_new never follows or replaces an existing entry (symlinks included).
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)
            .map_err(|_| "E_EXISTS")?;
        if file.write_all(&encoder.header()).is_err() {
            let _ = fs::remove_file(&part);
            return Err("E_IO");
        }
        Ok(Self {
            file,
            dir: dir.to_path_buf(),
            part,
            path,
            encoder,
            buffer: Zeroizing::new(vec![0; CHUNK]),
            filled: 0,
            written: 0,
            body,
            records_left: records,
            total,
        })
    }

    fn emit(&mut self, len: usize) -> Result<(), Code> {
        let record = self
            .encoder
            .next(&self.buffer[..len])
            .map_err(|_| "E_CRYPTO")?;
        self.buffer[..len].zeroize();
        self.file.write_all(&record).map_err(|_| "E_IO")?;
        self.filled = 0;
        self.records_left -= 1;
        Ok(())
    }

    fn write(&mut self, mut data: &[u8]) -> Result<(), Code> {
        if data.len() as u64 > self.body - self.written {
            return Err("E_LENGTH");
        }
        while !data.is_empty() {
            let need = self.encoder.next_body_len().map_err(|_| "E_STATE")?;
            if need == 0 || need > CHUNK {
                return Err("E_STATE");
            }
            let take = (need - self.filled).min(data.len());
            self.buffer[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            self.written += take as u64;
            data = &data[take..];
            if self.filled == need {
                self.emit(need)?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(), Code> {
        if self.written != self.body || self.filled != 0 {
            return Err("E_LENGTH");
        }
        // Records after the body carry only padding.
        while self.records_left > 0 {
            if self.encoder.next_body_len().map_err(|_| "E_STATE")? != 0 {
                return Err("E_STATE");
            }
            self.emit(0)?;
        }
        self.encoder.finish().map_err(|_| "E_CRYPTO")?;
        self.file.sync_all().map_err(|_| "E_IO")?;
        if self.file.metadata().map_err(|_| "E_IO")?.len() != self.total {
            return Err("E_IO");
        }
        // Android forbids apps to hard-link files, so publish by rename. The
        // name is a random 128-bit blob id, checked absent at begin and here.
        if fs::symlink_metadata(&self.path).is_ok() {
            return Err("E_EXISTS");
        }
        fs::rename(&self.part, &self.path).map_err(|_| "E_IO")?;
        // If only this directory sync fails, the file is already published
        // although the call reports E_IO.
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|_| "E_IO")
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // Unfinished ciphertext is never kept; after finish this finds nothing.
        let _ = fs::remove_file(&self.part);
    }
}

static SESSIONS: Mutex<Vec<(i64, Writer)>> = Mutex::new(Vec::new());
static NEXT: AtomicI64 = AtomicI64::new(1);

fn take(session: i64) -> Result<Writer, Code> {
    let mut sessions = SESSIONS.lock().map_err(|_| "E_STATE")?;
    let at = sessions
        .iter()
        .position(|(id, _)| *id == session)
        .ok_or("E_STATE")?;
    Ok(sessions.swap_remove(at).1)
}

/// Authenticates the whole stream at `dir/name`; returns the body length and
/// its SHA-256.
fn verify(
    key: &[u8; 32],
    context: Context,
    name: &str,
    dir: &Path,
) -> Result<(u64, [u8; 32]), Code> {
    verify_bytes(key, context, name, dir, |_| Ok(()))
}

fn verify_bytes(
    key: &[u8; 32],
    context: Context,
    name: &str,
    dir: &Path,
    mut check: impl FnMut(&[u8]) -> Result<(), Code>,
) -> Result<(u64, [u8; 32]), Code> {
    let path = dir.join(name);
    if !fs::symlink_metadata(&path).map_err(|_| "E_IO")?.is_file() {
        return Err("E_FORMAT");
    }
    let mut file = File::open(&path).map_err(|_| "E_IO")?;
    // The length that counts is the opened file's.
    let meta = file.metadata().map_err(|_| "E_IO")?;
    if !meta.is_file() {
        return Err("E_FORMAT");
    }
    let mut header = [0; 45];
    file.read_exact(&mut header).map_err(|_| "E_FORMAT")?;
    let padded = u64::from_le_bytes(header[37..45].try_into().expect("8 bytes"));
    let mut reader = Reader::new(context, key, &header).map_err(|_| "E_FORMAT")?;
    let records = padded.div_ceil(CHUNK as u64);
    let expected = records
        .checked_mul(40)
        .and_then(|n| n.checked_add(padded))
        .and_then(|n| n.checked_add(45))
        .ok_or("E_FORMAT")?;
    if meta.len() != expected {
        return Err("E_FORMAT");
    }
    let mut sha = Sha256Stream::default();
    let mut body = 0u64;
    let mut record = vec![0; 24 + CHUNK + 16];
    for i in 0..records {
        let len = 40 + (padded - i * CHUNK as u64).min(CHUNK as u64) as usize;
        file.read_exact(&mut record[..len])
            .map_err(|_| "E_FORMAT")?;
        let plain = reader
            .authenticated_prefix(&record[..len])
            .map_err(|_| "E_CRYPTO")?;
        check(&plain)?;
        sha.update(&plain);
        body += plain.len() as u64;
    }
    reader.finish().map_err(|_| "E_CRYPTO")?;
    if file.read(&mut [0]).map_err(|_| "E_IO")? != 0 {
        return Err("E_FORMAT");
    }
    Ok((body, sha.finish()))
}

fn key32(bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(bytes.try_into().expect("32 bytes"))
}

/// `long begin(ByteBuffer key32, ByteBuffer ids48, long body, String dir)`:
/// starts sealing `body` bytes into `dir/<blob hex>`; returns a session id.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*` and live local references.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_begin(
    env: Env,
    _class: JObject,
    key: JObject,
    ids: JObject,
    body: i64,
    dir: JObject,
) -> i64 {
    // SAFETY: `env` and the references come from the JVM for this call.
    unsafe {
        call(env, 0, || {
            let key = key32(direct(env, key, 32, true)?);
            let ids = direct(env, ids, 48, true)?;
            let dir = directory(env, dir)?;
            let body = u64::try_from(body).map_err(|_| "E_LENGTH")?;
            let (context, name) = context(ids);
            let mut sessions = SESSIONS.lock().map_err(|_| "E_STATE")?;
            if sessions.len() >= MAX_SESSIONS {
                return Err("E_STATE");
            }
            let writer = Writer::begin(&key, context, &name, body, &dir)?;
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            sessions.push((id, writer));
            Ok(id)
        })
    }
}

/// `void write(long session, ByteBuffer data, int offset, int length)`:
/// seals the next `length` body bytes of a direct buffer.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*` and live local references.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_write(
    env: Env,
    _class: JObject,
    session: i64,
    data: JObject,
    offset: i32,
    length: i32,
) {
    // SAFETY: `env` and the references come from the JVM for this call.
    unsafe {
        call(env, (), || {
            let offset = usize::try_from(offset).map_err(|_| "E_ARG")?;
            let length = usize::try_from(length).map_err(|_| "E_ARG")?;
            let end = offset.checked_add(length).ok_or("E_ARG")?;
            let data = direct(env, data, end, false)?;
            let mut sessions = SESSIONS.lock().map_err(|_| "E_STATE")?;
            let at = sessions
                .iter()
                .position(|(id, _)| *id == session)
                .ok_or("E_STATE")?;
            let result = sessions[at].1.write(&data[offset..end]);
            if result.is_err() {
                // A failed stream is never continued: its part file goes now.
                drop(sessions.swap_remove(at));
            }
            result
        })
    }
}

/// `void finish(long session)`: completes and publishes the stream.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_finish(
    env: Env,
    _class: JObject,
    session: i64,
) {
    // SAFETY: `env` comes from the JVM for this call.
    // The table stays locked until the stream is published, so a concurrent
    // sweep never sees its part as abandoned.
    unsafe {
        call(env, (), || {
            let mut sessions = SESSIONS.lock().map_err(|_| "E_STATE")?;
            let at = sessions
                .iter()
                .position(|(id, _)| *id == session)
                .ok_or("E_STATE")?;
            sessions.swap_remove(at).1.finish()
        })
    }
}

/// `void abort(long session)`: drops the stream and its part file.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_abort(
    env: Env,
    _class: JObject,
    session: i64,
) {
    // SAFETY: `env` comes from the JVM for this call.
    unsafe { call(env, (), || take(session).map(drop)) }
}

/// `long verify(ByteBuffer key32, ByteBuffer ids48, String dir, ByteBuffer sha32)`:
/// authenticates `dir/<blob hex>` completely; writes the body's SHA-256 and
/// returns its length.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*` and live local references.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_verify(
    env: Env,
    _class: JObject,
    key: JObject,
    ids: JObject,
    dir: JObject,
    out: JObject,
) -> i64 {
    // SAFETY: `env` and the references come from the JVM for this call.
    unsafe {
        call(env, -1, || {
            let key = key32(direct(env, key, 32, true)?);
            let ids = direct(env, ids, 48, true)?;
            let dir = directory(env, dir)?;
            let (out, _) = raw_direct(env, out, 32, true)?;
            let (context, name) = context(ids);
            let (body, sha) = verify(&key, context, &name, &dir)?;
            // SAFETY: `out` holds exactly 32 bytes; written after every read.
            std::ptr::copy_nonoverlapping(sha.as_ptr(), out, 32);
            i64::try_from(body).map_err(|_| "E_FORMAT")
        })
    }
}

/// `int sweep(String dir)`: removes unfinished `<blob hex>.part` files left by
/// an interrupted run; returns how many. Parts of streams still open in this
/// process are kept.
///
/// # Safety
/// Called by the JVM with a valid `JNIEnv*` and live local references.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_com_privatale_mediatest_MediaVault_sweep(
    env: Env,
    _class: JObject,
    dir: JObject,
) -> i32 {
    // SAFETY: `env` and the references come from the JVM for this call.
    unsafe {
        call(env, -1, || {
            let dir = directory(env, dir)?;
            // Held throughout: no stream can begin or finish while parts go.
            let sessions = SESSIONS.lock().map_err(|_| "E_STATE")?;
            let mut removed = 0;
            for entry in fs::read_dir(&dir).map_err(|_| "E_IO")? {
                let entry = entry.map_err(|_| "E_IO")?;
                let name = entry.file_name();
                let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".part")) else {
                    continue;
                };
                let ours = stem.len() == 32
                    && stem
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
                let open = sessions.iter().any(|(_, w)| w.part == entry.path());
                if ours && !open && entry.file_type().map_err(|_| "E_IO")?.is_file() {
                    fs::remove_file(entry.path()).map_err(|_| "E_IO")?;
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }
}
