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
// Test-only bounded ABI. Caller owns all allocations and pointer/length pairs.
#[path = "support/document_cases.rs"]
mod document_cases;
use std::sync::Mutex;
static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
#[unsafe(no_mangle)]
pub extern "C" fn doc_alloc(n: u32) -> *mut u8 {
    assert!(n <= 4_000_000);
    Box::into_raw(vec![0u8; n as usize].into_boxed_slice()).cast()
}
/// # Safety
/// Pointer/length must be an outstanding allocation returned by doc_alloc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn doc_free(p: *mut u8, n: u32) {
    unsafe {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            p, n as usize,
        )))
    }
}
/// # Safety
/// Pointer/length must refer to initialized bytes within a live doc_alloc buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn doc_run(p: *const u8, n: u32) -> *const u8 {
    let input = unsafe { std::slice::from_raw_parts(p, n as usize) };
    let mut out = OUTPUT.lock().unwrap();
    *out = document_cases::execute(input);
    out.as_ptr()
}
#[unsafe(no_mangle)]
pub extern "C" fn doc_len() -> u32 {
    OUTPUT.lock().unwrap().len().try_into().unwrap()
}
