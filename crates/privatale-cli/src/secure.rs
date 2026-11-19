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
//! Linux file/IPC ownership and mandatory locked long-lived key storage.
use crate::{Result, Safe};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    ptr::NonNull,
};
use zeroize::Zeroizing;
/// One IPC frame: room for a full document (1.5 MiB of text) even when JSON
/// escapes every character (`\u00XX`, 6 bytes), plus the envelope.
pub const MAX_FRAME: usize = 10 * 1024 * 1024;
pub fn harden() -> Result<()> {
    // SAFETY: process-local settings, no pointers retained or privilege escalation.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("E_HARDEN");
        }
        let r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &r) != 0 {
            return Err("E_HARDEN");
        }
        libc::umask(0o077);
        // One glibc malloc arena: helper-thread arenas reserve PROT_NONE space
        // and grow it with mprotect, which MCL_FUTURE does not lock (only new
        // mappings/brk). The main arena grows via brk/mmap, both locked. Must
        // run before the process starts other threads. Returns 1 on success.
        if libc::mallopt(libc::M_ARENA_MAX, 1) != 1 {
            return Err("E_HARDEN");
        }
        // Fixed thresholds instead of glibc's dynamic ones. After a large
        // mmap'd block is freed, glibc raises the mmap threshold to its size
        // (up to 32 MiB) and the trim threshold to twice that, so later blocks
        // of that size come from the heap and stay there, locked, after free.
        // A full sync of large records then ran out of RLIMIT_MEMLOCK. With
        // fixed values a request above 128 KiB is eligible for its own
        // mapping whenever the allocator has to ask the kernel for memory
        // (subject to the mapping limit and to mmap succeeding), and freeing
        // more than 128 KiB at the heap top triggers an attempt to return it.
        if libc::mallopt(libc::M_MMAP_THRESHOLD, LARGE_BLOCK) != 1
            || libc::mallopt(libc::M_TRIM_THRESHOLD, LARGE_BLOCK) != 1
        {
            return Err("E_HARDEN");
        }
    }
    Ok(())
}
/// glibc's initial mmap/trim threshold, kept fixed (see [`harden`]).
const LARGE_BLOCK: libc::c_int = 128 * 1024;
/// The agent locks every page it maps (`MCL_FUTURE`). Below this limit a
/// large record or an attachment chunk makes an allocation fail, which aborts
/// the agent in the middle of an operation; it refuses to start instead.
pub const MIN_MEMLOCK: u64 = 64 << 20;
/// `E_MEMLOCK_LIMIT` unless `RLIMIT_MEMLOCK` allows [`MIN_MEMLOCK`]. The limit
/// is never raised here (fail closed, docs/architecture/p3-linux-cli.md).
pub fn memlock_budget() -> Result<()> {
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one correctly sized struct.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut l) } != 0 {
        return Err("E_MEMLOCK_LIMIT");
    }
    if l.rlim_cur != libc::RLIM_INFINITY && l.rlim_cur < MIN_MEMLOCK {
        return Err("E_MEMLOCK_LIMIT");
    }
    Ok(())
}
pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}
pub fn directory(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err("E_PATH");
    }
    let mut current = PathBuf::new();
    for c in path.components() {
        if !matches!(
            c,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        ) {
            return Err("E_PATH");
        }
        current.push(c);
        match fs::symlink_metadata(&current) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&current)
                    .safe("E_PATH")?;
            }
            Err(_) => return Err("E_PATH"),
            Ok(_) => {}
        }
        let m = fs::symlink_metadata(&current).safe("E_PATH")?;
        if !m.is_dir()
            || (m.uid() != uid() && m.uid() != 0)
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err("E_PATH");
        }
    }
    let m = fs::symlink_metadata(path).safe("E_PATH")?;
    if m.uid() != uid() || m.mode() & 0o777 != 0o700 {
        return Err("E_PERMISSIONS");
    }
    fs::canonicalize(path).safe("E_PATH")
}
use std::os::unix::fs::DirBuilderExt;
pub fn open(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .safe("E_FILE")?;
    validate(&f)?;
    Ok(f)
}
fn validate(f: &File) -> Result<()> {
    let m = f.metadata().safe("E_FILE")?;
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("E_PERMISSIONS");
    }
    Ok(())
}
pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = open(path)?;
    if f.metadata().safe("E_FILE")?.len() > MAX_FRAME as u64 {
        return Err("E_LIMIT");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut f)
        .take((MAX_FRAME + 1) as u64)
        .read_to_end(&mut bytes)
        .safe("E_FILE")?;
    if bytes.len() > MAX_FRAME {
        return Err("E_LIMIT");
    }
    Ok(bytes)
}
pub fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .safe("E_EXISTS")?;
    f.write_all(bytes).safe("E_FILE")?;
    f.sync_all().safe("E_FILE")?;
    File::open(path.parent().ok_or("E_PATH")?)
        .safe("E_FILE")?
        .sync_all()
        .safe("E_FILE")
}
pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        open(path)?;
    }
    let tmp = path.with_extension(format!("{}.new", crate::hex(&crate::random::<16>()?)));
    create(&tmp, bytes)?;
    fs::rename(&tmp, path).safe("E_FILE")?;
    File::open(path.parent().ok_or("E_PATH")?)
        .safe("E_FILE")?
        .sync_all()
        .safe("E_FILE")
}
pub struct Lease {
    _file: File,
}
impl Lease {
    pub fn take(path: &Path) -> Result<Self> {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .safe("E_FILE")?;
        validate(&f)?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("E_BUSY");
        }
        Ok(Self { _file: f })
    }
}
fn authorized_peer(actual: u32) -> bool {
    actual == uid()
}
pub fn peer(stream: &UnixStream) -> Result<()> {
    let mut c = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: correctly sized writable ucred; fd remains owned by stream.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut c as *mut libc::ucred).cast(),
            &mut n,
        )
    } != 0
        || n as usize != std::mem::size_of::<libc::ucred>()
        || !authorized_peer(c.uid)
    {
        return Err("E_PEER");
    }
    Ok(())
}
/// Only long-lived AMK/marker bytes live here. Short-lived core crypto buffers
/// use core's existing Zeroizing implementations; this is not secure-heap erasure.
static KEY_OWNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static PROCESS_PINNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct KeyOwnership;
impl KeyOwnership {
    fn acquire() -> Result<Self> {
        KEY_OWNED
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| "E_MLOCK")?;
        Ok(Self)
    }
}
impl Drop for KeyOwnership {
    fn drop(&mut self) {
        KEY_OWNED.store(false, std::sync::atomic::Ordering::Release);
    }
}
struct PinOwnership;
impl PinOwnership {
    fn acquire() -> Result<Self> {
        PROCESS_PINNED
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            )
            .map_err(|_| "E_MLOCK")?;
        Ok(Self)
    }
}
impl Drop for PinOwnership {
    fn drop(&mut self) {
        PROCESS_PINNED.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub struct Keys {
    p: NonNull<u8>,
    size: usize,
    _ownership: KeyOwnership,
}
impl Keys {
    pub fn new() -> Result<Self> {
        let ownership = KeyOwnership::acquire()?;
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size < 64 {
            return Err("E_MLOCK");
        }
        let size = size as usize;
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return Err("E_MLOCK");
        }
        if unsafe { libc::mlock(p, size) } != 0
            || unsafe { libc::madvise(p, size, libc::MADV_DONTDUMP) } != 0
        {
            unsafe {
                libc::munlock(p, size);
                libc::munmap(p, size);
            }
            return Err("E_MLOCK");
        }
        Ok(Self {
            p: NonNull::new(p.cast()).ok_or("E_MLOCK")?,
            size,
            _ownership: ownership,
        })
    }
    pub fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.p.as_ptr(), 64) }
    }
    pub fn amk(&self) -> &[u8; 32] {
        unsafe { &*self.p.as_ptr().cast::<[u8; 32]>() }
    }
    pub fn marker(&self) -> &[u8; 32] {
        unsafe { &*self.p.as_ptr().add(32).cast::<[u8; 32]>() }
    }
}
impl Keys {
    fn wipe(&mut self) {
        unsafe {
            for n in 0..self.size {
                std::ptr::write_volatile(self.p.as_ptr().add(n), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
}
impl Drop for Keys {
    fn drop(&mut self) {
        self.wipe();
        unsafe {
            libc::munlock(self.p.as_ptr().cast(), self.size);
            libc::munmap(self.p.as_ptr().cast(), self.size);
        }
    }
}
pub fn tmpfs(path: &Path) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).safe("E_PATH")?;
    let mut s = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::statfs(c.as_ptr(), s.as_mut_ptr()) } != 0 {
        return Err("E_TMPFS");
    }
    let t = unsafe { s.assume_init() }.f_type;
    if t != libc::TMPFS_MAGIC && t != 0x858458f6_u32 as libc::__fsword_t {
        return Err("E_TMPFS");
    }
    Ok(())
}

/// Pin current writable mappings and all future allocations before opening
/// SQLCipher: long-lived C-library cipher keys must not rely on best-effort
/// per-allocation mlock. No claim is made for pre-unlock Argon2 scratch.
struct PinRollback<'a> {
    keys: &'a mut Keys,
    armed: bool,
}
impl Drop for PinRollback<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.keys.wipe();
            unsafe {
                libc::munlockall();
            }
        }
    }
}
struct ProcessMemory {
    _ownership: PinOwnership,
}
impl ProcessMemory {
    fn pin(keys: &mut Keys) -> Result<Self> {
        // A rejected second pin must have NO global lock/unlock side effects.
        let ownership = PinOwnership::acquire()?;
        let mut rollback = PinRollback { keys, armed: true };
        crate::memory_lock::pin_writable()?;
        rollback.armed = false;
        drop(rollback);
        Ok(Self {
            _ownership: ownership,
        })
    }
}
impl Drop for ProcessMemory {
    fn drop(&mut self) {
        // Only PinnedKeys owns a successful guard; its Keys field has already
        // wiped/unmapped the sole key page before this destructor is entered.
        debug_assert!(!KEY_OWNED.load(std::sync::atomic::Ordering::Acquire));
        unsafe {
            libc::munlockall();
        }
    }
}

/// Field order guarantees key wiping before process unpin on ALL error paths.
pub struct PinnedKeys {
    keys: Keys,
    _process: ProcessMemory,
}
impl PinnedKeys {
    pub fn new(mut keys: Keys) -> Result<Self> {
        let process = ProcessMemory::pin(&mut keys)?;
        Ok(Self {
            keys,
            _process: process,
        })
    }
}
impl std::ops::Deref for PinnedKeys {
    type Target = Keys;
    fn deref(&self) -> &Keys {
        &self.keys
    }
}
impl std::ops::DerefMut for PinnedKeys {
    fn deref_mut(&mut self) -> &mut Keys {
        &mut self.keys
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locked_keys_are_mandatory_excluded_from_dump_and_wiped() {
        let mut k = Keys::new().expect("mandatory mlock");
        k.bytes().fill(42);
        let address = k.p.as_ptr() as usize;
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut selected = false;
        let mut flags = None;
        for line in maps.lines() {
            if let Some(range) = line.split_whitespace().next().filter(|r| r.contains('-'))
                && let Some((a, b)) = range.split_once('-')
                && let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            {
                selected = a <= address && address < b;
            }
            if selected && line.starts_with("VmFlags:") {
                flags = Some(line.to_owned());
                break;
            }
        }
        let flags = flags.expect("kernel mapping flags");
        assert!(flags.split_whitespace().any(|s| s == "lo"));
        assert!(flags.split_whitespace().any(|s| s == "dd"));
        k.wipe();
        assert!(k.bytes().iter().all(|b| *b == 0));
    }
    #[test]
    fn memory_failure_is_fail_closed_and_process_is_nondumpable() {
        if std::env::var_os("P3_MEMORY_PROBE").is_some() {
            harden().unwrap();
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
            assert!(Keys::new().is_err());
            return;
        }
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "secure::tests::memory_failure_is_fail_closed_and_process_is_nondumpable",
            ])
            .env("P3_MEMORY_PROBE", "deny")
            .status()
            .unwrap();
        assert!(status.success());
    }
    /// With every new page locked (MCL_FUTURE), a large buffer must leave
    /// the locked budget when it is freed. glibc's dynamic mmap threshold
    /// would otherwise serve the next buffer of that size from the heap and
    /// keep it locked after free, so a full sync of large records ran out of
    /// RLIMIT_MEMLOCK. 3 MiB stays below the 8 MiB default limit.
    #[test]
    fn freed_large_buffers_leave_the_locked_budget() {
        /// The environment variables glibc malloc reads; other allocators'
        /// settings (for example `MALLOC_CONF`) do not affect it.
        const GLIBC_MALLOC_ENV: [&str; 8] = [
            "MALLOC_ARENA_MAX",
            "MALLOC_ARENA_TEST",
            "MALLOC_CHECK_",
            "MALLOC_MMAP_MAX_",
            "MALLOC_MMAP_THRESHOLD_",
            "MALLOC_PERTURB_",
            "MALLOC_TOP_PAD_",
            "MALLOC_TRIM_THRESHOLD_",
        ];
        if std::env::var_os("P3_MALLOC_PROBE").is_some() {
            // Fail closed if the marker is inherited instead of set by the
            // parent below: allocator settings from the environment would
            // hide a regression in the thresholds set by `harden`.
            assert_eq!(
                std::env::var_os("GLIBC_TUNABLES").as_deref(),
                Some(std::ffi::OsStr::new("glibc.malloc.arena_max=1")),
                "inherited GLIBC_TUNABLES"
            );
            for name in GLIBC_MALLOC_ENV {
                assert!(std::env::var_os(name).is_none(), "inherited {name}");
            }
            harden().unwrap();
            // As the agent: existing writable mappings and every later one.
            crate::memory_lock::pin_writable().unwrap();
            let locked = || -> usize {
                std::fs::read_to_string("/proc/self/status")
                    .unwrap()
                    .lines()
                    .find_map(|l| l.strip_prefix("VmLck:"))
                    .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
                    .unwrap()
            };
            let base = locked();
            for round in 0..4 {
                let buffer = std::hint::black_box(vec![1u8; 3 << 20]);
                assert!(
                    locked() >= base + 2 * 1024,
                    "round {round}: not locked ({} KiB over base)",
                    locked() - base
                );
                drop(buffer);
                assert!(
                    locked() < base + 1024,
                    "round {round}: {} KiB still locked after free",
                    locked() - base
                );
            }
            return;
        }
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        // The probe rejects exactly the variables removed here.
        for name in GLIBC_MALLOC_ENV {
            command.env_remove(name);
        }
        let output = command
            .args([
                "--exact",
                "secure::tests::freed_large_buffers_leave_the_locked_budget",
                "--test-threads=1",
            ])
            .env("P3_MALLOC_PROBE", "1")
            // The agent hardens before it starts threads, so it has one malloc
            // arena; libtest threads exist already here. Only the arena count
            // comes from the environment: the thresholds under test do not.
            .env("GLIBC_TUNABLES", "glibc.malloc.arena_max=1")
            // An inherited large thread stack alone would exceed the 8 MiB
            // default limit once pinned.
            .env("RUST_MIN_STACK", "262144")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // A renamed test would run nothing and still exit 0.
        assert!(stdout.contains("1 passed"), "{stdout}");
    }
    #[test]
    fn onfault_locks_guard_vma_data_without_populating_the_guard() {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        struct Mapping(*mut libc::c_void, usize);
        impl Drop for Mapping {
            fn drop(&mut self) {
                unsafe {
                    libc::munlock(self.0, self.1);
                    libc::munmap(self.0, self.1);
                }
            }
        }
        let _mapping = Mapping(ptr, page * 2);
        let modern = unsafe { libc::madvise(ptr, page, 102) } == 0;
        if !modern {
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINVAL)
            );
            assert_eq!(unsafe { libc::mprotect(ptr, page, libc::PROT_NONE) }, 0);
        }
        unsafe {
            std::ptr::write_volatile(ptr.cast::<u8>().add(page), 42);
        }
        if modern {
            assert_eq!(unsafe { libc::mlock(ptr, page * 2) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOMEM)
            );
            assert_eq!(unsafe { libc::munlock(ptr, page * 2) }, 0);
        }
        crate::memory_lock::lock_range(ptr as usize, ptr as usize + page * 2)
            .expect("mandatory guard-safe pin");
        assert_eq!(
            unsafe { std::ptr::read_volatile(ptr.cast::<u8>().add(page)) },
            42
        );
        println!(
            "guard probe mode: {}",
            if modern {
                "kernel lightweight"
            } else {
                "legacy PROT_NONE; lightweight API unavailable"
            }
        );
    }
    #[test]
    fn second_owner_does_not_unpin_first_and_rollback_wipes_before_unlock() {
        if std::env::var_os("P3_OWNER_PROBE").is_none() {
            let status=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","secure::tests::second_owner_does_not_unpin_first_and_rollback_wipes_before_unlock","--test-threads=1"])
                .env("P3_OWNER_PROBE","isolated").env("RUST_MIN_STACK","262144").status().unwrap();
            assert!(status.success());
            return;
        }
        harden().unwrap();
        let mut k = Keys::new().unwrap();
        k.bytes().fill(42);
        // This ownership test needs only a genuinely mlocked key page, not a
        // claim that the rest of this test runner has been process-pinned.
        let first = ProcessMemory {
            _ownership: PinOwnership::acquire().unwrap(),
        };
        assert!(Keys::new().is_err());
        assert!(ProcessMemory::pin(&mut k).is_err());
        assert!(k.bytes().iter().all(|b| *b == 42));
        let address = k.p.as_ptr() as usize;
        let maps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let mut selected = false;
        let mut locked = false;
        for line in maps.lines() {
            if let Some(range) = line.split_whitespace().next().filter(|s| s.contains('-'))
                && let Some((a, b)) = range.split_once('-')
                && let (Ok(a), Ok(b)) = (usize::from_str_radix(a, 16), usize::from_str_radix(b, 16))
            {
                selected = a <= address && address < b;
            }
            if selected && line.starts_with("VmFlags:") {
                locked = line.split_whitespace().any(|f| f == "lo");
                break;
            }
        }
        assert!(locked, "rejected owner must not globally unpin");
        // Successful-owner drop order: wipe/unmap Keys, release process locks,
        // and only then release the process-wide pin ownership.
        drop(k);
        drop(first);
        assert!(!KEY_OWNED.load(std::sync::atomic::Ordering::Acquire));
        assert!(!PROCESS_PINNED.load(std::sync::atomic::Ordering::Acquire));
        let mut k = Keys::new().unwrap();
        k.bytes().fill(42);
        let ownership = PinOwnership::acquire().unwrap();
        let rollback = PinRollback {
            keys: &mut k,
            armed: true,
        };
        drop(rollback);
        assert!(k.bytes().iter().all(|b| *b == 0));
        drop(k);
        drop(ownership);
    }
    #[test]
    fn peer_credentials_are_kernel_verified_and_wrong_uid_is_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        peer(&a).unwrap();
        peer(&b).unwrap();
        assert!(authorized_peer(uid()));
        assert!(!authorized_peer(uid().wrapping_add(1)));
    }
}
