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
//! Pin resident writable pages and every later fault, including modern pthread
//! VMAs with non-backed lightweight guards. No address range is skipped by mlock.
//!
//! Verification has ONE human-approved, narrowly checked exception: anonymous
//! kernel-droppable VMAs (`dp`, MAP_DROPPABLE) that are also excluded from core
//! dumps (`dd`). glibc's vDSO getrandom state lives there, created even by Rust
//! std's HashMap seeding; the kernel refuses `lo` for such VMAs, discards rather
//! than swaps them under pressure and never dumps them. Application key material
//! never comes from that cache: the workspace pins the raw-syscall getrandom
//! backend (see `random_backend`). Total droppable size is bounded by one page per
//! thread; any other unlocked writable page still fails closed.
use crate::{Result, Safe};

/// (start, end, writable, anonymous)
fn header(line: &str) -> Option<(usize, usize, bool, bool)> {
    let mut fields = line.split_whitespace();
    let (start, end) = fields.next()?.split_once('-')?;
    let perms = fields.next()?.as_bytes();
    if perms.len() != 4 {
        return None;
    }
    Some((
        usize::from_str_radix(start, 16).ok()?,
        usize::from_str_radix(end, 16).ok()?,
        perms[1] == b'w',
        // offset, device, inode, then an optional path/name.
        fields.nth(3).is_none(),
    ))
}

#[cfg(test)]
pub(crate) fn lock_range(start: usize, end: usize) -> Result<()> {
    lock_once(start, end).map_err(|errno| {
        eprintln!(
            "E_MLOCK_RANGE errno={errno} bytes={}",
            end.saturating_sub(start)
        );
        "E_MLOCK"
    })
}

/// Err(errno). Fixed numeric diagnostics only: never addresses or contents.
fn lock_once(start: usize, end: usize) -> std::result::Result<(), i32> {
    let len = end
        .checked_sub(start)
        .filter(|n| *n > 0)
        .ok_or(libc::EINVAL)?;
    // SAFETY: callers supply a current mapping in this process. MLOCK_ONFAULT
    // pins resident pages now and locks any nonresident page when faulted in.
    // It does not populate non-backed MADV_GUARD_INSTALL markers. Unlike a
    // first-page heuristic, it neither excludes writable data nor disables guards.
    if unsafe { libc::mlock2(start as *const libc::c_void, len, libc::MLOCK_ONFAULT) } != 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    Ok(())
}

const PASSES: usize = 16;

pub(crate) fn pin_writable() -> Result<()> {
    // Keep ordinary MCL_FUTURE: later mappings must also be locked. Existing
    // writable VMAs use mlock2 solely to avoid faulting inaccessible guard PTEs.
    if unsafe { libc::mlockall(libc::MCL_FUTURE) } != 0 {
        return Err("E_MLOCK");
    }
    // Another thread (e.g. the D-Bus runtime) may unmap, or unmap and replace,
    // a VMA between reading /proc/self/maps and mlock2, which then reports
    // ENOMEM. ENOMEM restarts the whole pass from a fresh snapshot, bounded;
    // exhaustion (including a genuine RLIMIT_MEMLOCK shortfall) and any other
    // errno fail closed. Replacement mappings are already locked by MCL_FUTURE,
    // and the final smaps verification below remains mandatory.
    let mut last = String::new();
    'pass: for _ in 0..PASSES {
        let maps = std::fs::read_to_string("/proc/self/maps").safe("E_MLOCK")?;
        for line in maps.lines() {
            let (start, end, writable, _) = header(line).ok_or("E_MLOCK")?;
            if !writable {
                continue;
            }
            match lock_once(start, end) {
                Ok(()) => {}
                Err(libc::ENOMEM) => {
                    last = maps;
                    continue 'pass;
                }
                Err(errno) => {
                    eprintln!("E_MLOCK_RANGE errno={errno} bytes={}", end - start);
                    summary(&maps);
                    return Err("E_MLOCK");
                }
            }
        }
        return verify_writable();
    }
    eprintln!("E_MLOCK_UNSTABLE passes={PASSES}");
    summary(&last);
    Err("E_MLOCK")
}

/// Sizes only (no addresses/names): writable VMA count/bytes, largest, VmLck.
fn summary(maps: &str) {
    let (mut count, mut total, mut largest) = (0usize, 0usize, 0usize);
    for (start, end, writable, _) in maps.lines().filter_map(header) {
        if writable {
            let n = end.saturating_sub(start);
            count += 1;
            total = total.saturating_add(n);
            largest = largest.max(n);
        }
    }
    let locked = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmLck:"))
                .map(str::to_owned)
        })
        .unwrap_or_default();
    eprintln!(
        "E_MLOCK_SUMMARY writable_vmas={count} writable_bytes={total} largest={largest} {locked}"
    );
}

pub(crate) fn verify_writable() -> Result<()> {
    let maps = std::fs::read_to_string("/proc/self/smaps").safe("E_MLOCK")?;
    let status = std::fs::read_to_string("/proc/self/status").safe("E_MLOCK")?;
    verify(&maps, &status, page_size()?)
}

fn page_size() -> Result<usize> {
    // SAFETY: sysconf retains no pointers.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(page)
        .ok()
        .filter(|p| *p > 0)
        .ok_or("E_MLOCK")
}

fn threads(status: &str) -> Option<usize> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))?
        .trim()
        .parse()
        .ok()
}

fn verify(maps: &str, status: &str, page: usize) -> Result<()> {
    let mut writable = false;
    let mut anonymous = false;
    let mut flags_seen = false;
    let mut region_bytes = 0usize;
    let mut droppable = 0usize;
    for line in maps.lines() {
        if let Some((start, end, next_writable, next_anonymous)) = header(line) {
            region_bytes = end.checked_sub(start).ok_or("E_MLOCK")?;
            if writable && !flags_seen {
                return Err("E_MLOCK");
            }
            writable = next_writable;
            anonymous = next_anonymous;
            flags_seen = false;
        } else if writable && line.starts_with("VmFlags:") {
            let has = |f: &str| line.split_whitespace().any(|s| s == f);
            if !has("lo") {
                if !(anonymous && has("dp") && has("dd")) {
                    eprintln!("E_MLOCK_VERIFY_UNLOCKED bytes={region_bytes} {line}");
                    return Err("E_MLOCK");
                }
                droppable = droppable.checked_add(region_bytes).ok_or("E_MLOCK")?;
            }
            flags_seen = true;
        }
    }
    if writable && !flags_seen {
        return Err("E_MLOCK");
    }
    let limit = threads(status)
        .and_then(|t| t.checked_mul(page))
        .ok_or("E_MLOCK")?;
    if droppable > limit {
        eprintln!("E_MLOCK_VERIFY_DROPPABLE bytes={droppable}");
        return Err("E_MLOCK");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::verify;
    const P: usize = 4096;
    fn vma(start: usize, len: usize, name: &str, flags: &str) -> String {
        format!(
            "{start:x}-{:x} rw-p 00000000 00:00 0 {name}\nRss: 4 kB\nVmFlags: {flags}\n",
            start + len
        )
    }
    const ONE: &str = "Name:\tx\nThreads:\t1\n";
    const TWO: &str = "Name:\tx\nThreads:\t2\n";

    #[test]
    fn droppable_exception_is_narrow() {
        let locked = vma(0x1000, P, "", "rd wr mr mw me lo ac sd");
        let dp = vma(0x10000, P, "", "rd wr mr mw me nr wf dd sd dp");
        assert_eq!(verify(&(locked.clone() + &dp), ONE, P), Ok(()));
        // Ordinary unlocked writable data, even if not dumpable, fails.
        let plain = vma(0x20000, P, "", "rd wr mr mw me dd sd");
        assert!(verify(&(locked.clone() + &plain), ONE, P).is_err());
        // Droppable without dd, or file-backed/named, fails.
        let no_dd = vma(0x30000, P, "", "rd wr mr mw me nr wf sd dp");
        assert!(verify(&no_dd, ONE, P).is_err());
        let named = vma(0x40000, P, "[heap]", "rd wr mr mw me dd sd dp");
        assert!(verify(&named, ONE, P).is_err());
        let file = vma(0x50000, P, "/tmp/x", "rd wr mr mw me dd sd dp");
        assert!(verify(&file, ONE, P).is_err());
        // Bounded to one page per thread.
        let big = vma(0x60000, 2 * P, "", "rd wr mr mw me nr wf dd sd dp");
        assert!(verify(&big, ONE, P).is_err());
        assert_eq!(verify(&big, TWO, P), Ok(()));
        assert!(verify(&(dp.clone() + &vma(0x70000, P, "", "rd wr dd dp")), ONE, P).is_err());
        // Missing thread count or VmFlags fails closed.
        assert!(verify(&dp, "Name:\tx\n", P).is_err());
        assert!(verify("10000-11000 rw-p 00000000 00:00 0\n", ONE, P).is_err());
    }

    fn droppable_vmas() -> usize {
        count_droppable_vmas(&std::fs::read_to_string("/proc/self/smaps").unwrap())
    }

    fn count_droppable_vmas(smaps: &str) -> usize {
        smaps
            .lines()
            .filter(|l| l.starts_with("VmFlags:") && l.split_whitespace().any(|f| f == "dp"))
            .count()
    }

    /// Key material comes from the raw syscall, never glibc's vDSO cache. A
    /// fresh process/thread proves the getrandom crate (shared by Core) creates
    /// no droppable state on every runner. A dedicated CI job also requires the
    /// libc control on a runner with vDSO getrandom support.
    #[test]
    fn entropy_bypasses_glibc_droppable_cache() {
        const NAME: &str = "memory_lock::tests::entropy_bypasses_glibc_droppable_cache";
        if std::env::var("PRIVATALE_P3_ENTROPY_CHILD").as_deref() != Ok(NAME) {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--test-threads=1"])
                .env("PRIVATALE_P3_ENTROPY_CHILD", NAME)
                .status()
                .unwrap();
            assert!(status.success(), "isolated entropy child failed");
            if let Some(probe) = std::env::var_os("PRIVATALE_LIBC_ENTROPY_PROBE") {
                // glibc pools multiple threads' RNG states on one page. A
                // separate C process avoids any early RNG calls by Rust std.
                let observe = |mode| {
                    let output = std::process::Command::new(&probe)
                        .arg(mode)
                        .output()
                        .expect("run the libc entropy probe");
                    assert!(output.status.success(), "libc entropy probe failed");
                    count_droppable_vmas(std::str::from_utf8(&output.stdout).unwrap())
                };
                let before = observe("baseline");
                assert_eq!(before, 0, "libc probe baseline is not clean");
                assert!(
                    observe("libc") > before,
                    "detector did not observe new libc state"
                );
            }
            return;
        }
        std::thread::spawn(|| {
            let before = droppable_vmas();
            let mut b = [0u8; 64];
            for _ in 0..64 {
                getrandom::fill(&mut b).unwrap();
                crate::random::<32>().unwrap();
            }
            b.fill(0);
            assert_eq!(droppable_vmas(), before, "getrandom used glibc's cache");
        })
        .join()
        .unwrap();
    }

    /// Concurrent unmapping (as the D-Bus runtime does) must not fail pinning,
    /// and the result must still verify every remaining writable VMA as locked.
    #[test]
    fn pinning_survives_concurrent_unmap_churn() {
        const NAME: &str = "memory_lock::tests::pinning_survives_concurrent_unmap_churn";
        if std::env::var("PRIVATALE_P3_CHURN_CHILD").as_deref() != Ok(NAME) {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--test-threads=1"])
                .env("PRIVATALE_P3_CHURN_CHILD", NAME)
                .env("MALLOC_ARENA_MAX", "1")
                .status()
                .unwrap();
            assert!(status.success(), "isolated churn child failed");
            return;
        }
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        crate::secure::harden().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let churn = std::thread::spawn(move || {
            while !flag.load(Ordering::Relaxed) {
                // SAFETY: private anonymous mapping, unmapped immediately.
                unsafe {
                    let p = libc::mmap(
                        std::ptr::null_mut(),
                        8192,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    );
                    if p != libc::MAP_FAILED {
                        libc::munmap(p, 8192);
                    }
                }
            }
        });
        let mut result = Ok(());
        for _ in 0..20 {
            result = super::pin_writable();
            if result.is_err() {
                break;
            }
            // SAFETY: test-only child; drop locks before the next attempt.
            unsafe { libc::munlockall() };
        }
        stop.store(true, Ordering::Relaxed);
        churn.join().unwrap();
        assert_eq!(result, Ok(()));
    }
}
