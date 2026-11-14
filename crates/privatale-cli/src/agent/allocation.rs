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
//! Agent-only SQLite backing allocations, with exclusive pages per allocation.
//!
//! SQLCipher's allocator wraps this hook, retaining its overwrite/lock behavior.
//! Its page-rounded munlock on free must never reach another live allocation,
//! particularly the persistent private heap containing codec keys. No system
//! allocator interposition, SQLCipher build flag, or shared-heap fallback.
use crate::Result;
use rusqlite::ffi;
use std::{
    ffi::{c_int, c_void},
    mem::{align_of, size_of},
    ptr,
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
};

static INSTALL: AtomicU8 = AtomicU8::new(0);
static PAGE: AtomicUsize = AtomicUsize::new(0);
const MAGIC: usize = 0x5033_414c;

#[repr(C, align(16))]
struct Header {
    length: usize,
    check: usize,
}
const HEADER: usize = size_of::<Header>();

/// Must be the agent's first SQLite operation. A failed/late/repeated install
/// refuses startup; callbacks are never removed while SQLite might retain them.
pub(super) fn install() -> Result<()> {
    INSTALL
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "E_SQLITE_ALLOCATOR")?;
    // SAFETY: sysconf does not retain pointers or modify process limits.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0
        || !(page as usize).is_power_of_two()
        || !(page as usize).is_multiple_of(align_of::<Header>())
    {
        return Err("E_SQLITE_ALLOCATOR");
    }
    PAGE.store(page as usize, Ordering::Release);
    let mut methods = ffi::sqlite3_mem_methods {
        xMalloc: Some(allocate),
        xFree: Some(free),
        xRealloc: Some(reallocate),
        xSize: Some(size),
        xRoundup: Some(roundup),
        xInit: Some(initialize),
        xShutdown: Some(shutdown),
        pAppData: ptr::null_mut(),
    };
    // SAFETY: before any agent SQLite use; SQLite copies this table. All function
    // pointers have process lifetime, pAppData is null, and callbacks never panic
    // or allocate through SQLite. A prior sqlite3_initialize yields MISUSE.
    if unsafe { ffi::sqlite3_config(ffi::SQLITE_CONFIG_MALLOC, &mut methods) } != ffi::SQLITE_OK {
        return Err("E_SQLITE_ALLOCATOR");
    }
    INSTALL.store(2, Ordering::Release);
    Ok(())
}

fn layout(n: c_int) -> Option<(usize, c_int)> {
    if n <= 0 {
        return None;
    }
    let page = PAGE.load(Ordering::Acquire);
    if page == 0 {
        return None;
    }
    let length = (n as usize).checked_add(HEADER)?.checked_add(page - 1)? & !(page - 1);
    let usable = c_int::try_from(length.checked_sub(HEADER)?).ok()?;
    Some((length, usable))
}

unsafe extern "C" fn roundup(n: c_int) -> c_int {
    layout(n).map_or(0, |(_, usable)| usable)
}

unsafe extern "C" fn allocate(n: c_int) -> *mut c_void {
    let Some((length, _)) = layout(n) else {
        return ptr::null_mut();
    };
    // SAFETY: a fresh anonymous mapping exclusively owned by this allocation.
    let base = unsafe {
        libc::mmap(
            ptr::null_mut(),
            length,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        return ptr::null_mut();
    }
    // Pin even if called before the process-wide guard, and do not rely on
    // SQLCipher's best-effort mlock. This is a fresh non-guard mapping.
    // SAFETY: base/length describe precisely the owned mapping.
    if unsafe { libc::mlock(base, length) } != 0
        || unsafe { libc::madvise(base, length, libc::MADV_DONTDUMP) } != 0
    {
        // No caller data has entered the zero-initialized mapping yet.
        unsafe { libc::munmap(base, length) };
        return ptr::null_mut();
    }
    // The returned pointer is 16-byte aligned, not page-aligned. Header and
    // payload share ONLY this allocation's exclusive pages. xSize includes the
    // full payload: SQLCipher rounds (pointer offset + size) to exactly length,
    // never a byte/page of a neighboring allocation.
    unsafe {
        base.cast::<Header>().write(Header {
            length,
            check: MAGIC ^ length,
        });
        base.cast::<u8>().add(HEADER).cast()
    }
}

/// SQLite passes only live pointers returned by our callbacks. Corrupt metadata
/// is fatal, not an excuse to unmap/unlock an unverified address range.
unsafe fn header(p: *mut c_void) -> (*mut u8, usize) {
    let base = unsafe { p.cast::<u8>().sub(HEADER) };
    let h = unsafe { &*base.cast::<Header>() };
    let page = PAGE.load(Ordering::Acquire);
    if page == 0
        || h.length <= HEADER
        || h.length % page != 0
        || h.length - HEADER > c_int::MAX as usize
        || h.check != MAGIC ^ h.length
    {
        // SAFETY: fail closed on memory corruption; no diagnostics/key data.
        unsafe { libc::_exit(74) };
    }
    (base, h.length)
}

unsafe extern "C" fn size(p: *mut c_void) -> c_int {
    if p.is_null() {
        return 0;
    }
    let (_, length) = unsafe { header(p) };
    (length - HEADER) as c_int
}

unsafe fn release(p: *mut c_void, observe: impl FnOnce(*const u8, usize)) {
    if p.is_null() {
        return;
    }
    let (base, length) = unsafe { header(p) };
    // SAFETY: exclusive mapped bytes; volatile stores cannot be optimized away.
    // Include padding/header, then unmap ONLY this allocation. No munlockall.
    for offset in 0..length {
        unsafe { ptr::write_volatile(base.add(offset), 0) };
    }
    observe(base, length);
    unsafe { libc::munmap(base.cast(), length) };
}

unsafe extern "C" fn free(p: *mut c_void) {
    unsafe { release(p, |_, _| {}) };
}

unsafe extern "C" fn reallocate(p: *mut c_void, n: c_int) -> *mut c_void {
    if p.is_null() {
        return unsafe { allocate(n) };
    }
    if n == 0 {
        unsafe { free(p) };
        return ptr::null_mut();
    }
    let new = unsafe { allocate(n) };
    if new.is_null() {
        // SQLite realloc failure must leave the original live and protected.
        return ptr::null_mut();
    }
    let count = (unsafe { size(p) } as usize).min(n as usize);
    unsafe {
        ptr::copy_nonoverlapping(p.cast::<u8>(), new.cast::<u8>(), count);
        free(p);
    }
    new
}

unsafe extern "C" fn initialize(_: *mut c_void) -> c_int {
    if PAGE.load(Ordering::Acquire) == 0 {
        ffi::SQLITE_ERROR
    } else {
        ffi::SQLITE_OK
    }
}
unsafe extern "C" fn shutdown(_: *mut c_void) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, process::Command};

    // Never change the test harness's process-global SQLite allocator/limits.
    fn child(name: &str) -> bool {
        if std::env::var("PRIVATALE_P3_ALLOCATOR_CHILD").as_deref() == Ok(name) {
            crate::secure::harden().unwrap();
            return true;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--test-threads=1"])
            .env("PRIVATALE_P3_ALLOCATOR_CHILD", name)
            .status()
            .unwrap();
        assert!(status.success(), "isolated allocator child failed");
        false
    }
    fn locked(p: *mut c_void) -> bool {
        let address = p as usize;
        let mut selected = false;
        for line in fs::read_to_string("/proc/self/smaps").unwrap().lines() {
            let Some(first) = line.split_whitespace().next() else {
                continue;
            };
            if let Some((start, end)) = first.split_once('-')
                && let (Ok(start), Ok(end)) = (
                    usize::from_str_radix(start, 16),
                    usize::from_str_radix(end, 16),
                )
            {
                selected = start <= address && address < end;
            }
            if selected && line.starts_with("VmFlags:") {
                return line.split_whitespace().any(|flag| flag == "lo");
            }
        }
        false
    }
    fn zero_limit() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
            0
        );
        limit.rlim_cur = 0;
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
    }

    #[test]
    fn layout_reallocation_and_wipe() {
        if !child("agent::allocation::tests::layout_reallocation_and_wipe") {
            return;
        }
        install().unwrap();
        unsafe {
            assert!(allocate(0).is_null());
            assert!(allocate(-1).is_null());
            assert_eq!(roundup(c_int::MAX), 0);
            let p = allocate(32);
            assert!(!p.is_null());
            assert_eq!(p as usize % 16, 0);
            assert!(locked(p));
            ptr::write_bytes(p.cast::<u8>(), 0x5a, 32);
            let next = reallocate(p, 8192);
            assert!(!next.is_null());
            assert!(locked(next));
            assert!(
                std::slice::from_raw_parts(next.cast::<u8>(), 32)
                    .iter()
                    .all(|&b| b == 0x5a)
            );
            let mut observed = false;
            release(next, |base, length| {
                observed = true;
                assert!(
                    std::slice::from_raw_parts(base, length)
                        .iter()
                        .all(|&b| b == 0)
                );
            });
            assert!(observed);
        }
    }

    #[test]
    fn exhausted_lock_budget_preserves_old_allocation() {
        if !child("agent::allocation::tests::exhausted_lock_budget_preserves_old_allocation") {
            return;
        }
        install().unwrap();
        unsafe {
            let p = allocate(32);
            assert!(!p.is_null());
            ptr::write_bytes(p.cast::<u8>(), 0x5a, 32);
            zero_limit();
            assert!(allocate(32).is_null());
            assert!(reallocate(p, 8192).is_null());
            assert!(locked(p));
            assert!(
                std::slice::from_raw_parts(p.cast::<u8>(), 32)
                    .iter()
                    .all(|&b| b == 0x5a)
            );
            free(p);
        }
    }

    #[test]
    fn real_paired_store_initializes_within_eight_mib_lock_budget() {
        if !child(
            "agent::allocation::tests::real_paired_store_initializes_within_eight_mib_lock_budget",
        ) {
            return;
        }
        use privatale_core::native_store::{Store, SyncStore};
        use std::{os::unix::fs::DirBuilderExt, path::PathBuf, time::SystemTime};
        // Lower only; never raise either the user's soft or hard limit.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
            0
        );
        limit.rlim_cur = limit.rlim_cur.min(8 * 1024 * 1024);
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
        install().unwrap();
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = PathBuf::from(format!(
            "/tmp/privatale-p3-allocator-store-{}-{nonce}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let fixture = Fixture(root);
        // Test only the full paired Store/SyncStore allocator resource path.
        // This does NOT replace/skip the production process-wide guard; actual
        // CLI/agent tests still fail on the separate RNG mapping blocker.
        let store = Store::create(
            &fixture.0.join("db"),
            &[7; 32],
            [1; 16],
            [2; 16],
            [3; 32],
            crate::profile::BUDGET,
        )
        .unwrap();
        store.protect_memory().unwrap();
        let store = SyncStore::new(store).unwrap();
        assert!(store.document_ids(8).unwrap().is_empty());
        drop(store);
    }

    #[test]
    fn late_install_refuses() {
        if !child("agent::allocation::tests::late_install_refuses") {
            return;
        }
        let _db = rusqlite::Connection::open_in_memory().unwrap();
        assert_eq!(install(), Err("E_SQLITE_ALLOCATOR"));
    }

    #[test]
    fn real_sqlcipher_free_preserves_live_private_heap() {
        if !child("agent::allocation::tests::real_sqlcipher_free_preserves_live_private_heap") {
            return;
        }
        install().unwrap();
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.pragma_update(None, "cipher_memory_security", "ON")
            .unwrap();
        // Synthetic key inside this child only, never argv/env/output/user data.
        db.pragma_update(None, "key", "synthetic-allocator-regression")
            .unwrap();
        db.execute_batch("CREATE TABLE synthetic(value INTEGER);")
            .unwrap();
        let enabled: String = db
            .query_row("PRAGMA cipher_memory_security", [], |r| r.get(0))
            .unwrap();
        assert_eq!(enabled, "1");
        unsafe extern "C" {
            fn sqlcipher_malloc(size: u64) -> *mut c_void;
            fn sqlcipher_free(p: *mut c_void, size: u64);
        }
        unsafe {
            // Same real private heap as the live codec key, not a mocked buffer.
            let sentinel = sqlcipher_malloc(32);
            let a = ffi::sqlite3_malloc64(32);
            let b = ffi::sqlite3_malloc64(32);
            assert!(!sentinel.is_null() && !a.is_null() && !b.is_null());
            assert!(locked(sentinel) && locked(a) && locked(b));
            ptr::write_bytes(sentinel.cast::<u8>(), 0x5a, 32);
            ptr::write_bytes(a.cast::<u8>(), 0x5a, 32);
            // Use SQLite's public size API, not our private allocation header:
            // this regression also checks the old shared allocator's behavior.
            let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
            let base_a = ((a as usize) & !(page - 1)) as *mut u8;
            let base_b = ((b as usize) & !(page - 1)) as *mut u8;
            let len_a =
                (a as usize % page + ffi::sqlite3_msize(a) as usize + page - 1) & !(page - 1);
            let len_b =
                (b as usize % page + ffi::sqlite3_msize(b) as usize + page - 1) & !(page - 1);
            ffi::sqlite3_free(b);
            let allocation_locked = locked(a);
            let private_heap_locked = locked(sentinel);
            assert!(
                allocation_locked && private_heap_locked,
                "allocation_locked={allocation_locked} private_heap_locked={private_heap_locked}"
            );
            assert!(
                base_a as usize + len_a <= base_b as usize
                    || base_b as usize + len_b <= base_a as usize
            );
            assert_eq!(install(), Err("E_SQLITE_ALLOCATOR"));
            assert!(locked(a) && locked(sentinel));
            assert!(
                std::slice::from_raw_parts(a.cast::<u8>(), 32)
                    .iter()
                    .all(|&v| v == 0x5a)
            );
            assert!(
                std::slice::from_raw_parts(sentinel.cast::<u8>(), 32)
                    .iter()
                    .all(|&v| v == 0x5a)
            );
            db.execute_batch("INSERT INTO synthetic VALUES(1); DELETE FROM synthetic;")
                .unwrap();
            assert!(locked(sentinel));
            sqlcipher_free(sentinel, 32);
            ffi::sqlite3_free(a);
        }
    }
}
