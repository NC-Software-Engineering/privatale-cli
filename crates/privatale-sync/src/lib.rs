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
//! Portable replication machine and Linux sync adapters.

// Key material must not pass through glibc's userspace getrandom cache, which
// lives in a kernel-droppable mapping the agent cannot mlock
// (crates/privatale-cli/src/memory_lock.rs).
// rustdoc --test does not receive target rustflags; doctests link the getrandom
// rlib that cargo already compiled with the raw backend.
#[cfg(all(
    target_os = "linux",
    not(getrandom_backend = "linux_raw"),
    not(doctest)
))]
compile_error!("build with --cfg getrandom_backend=\"linux_raw\" (see .cargo/config.toml)");

#[cfg(target_os = "linux")]
pub mod account_format;
pub mod keyring;
pub mod machine;
#[cfg(target_os = "linux")]
pub mod media;
pub mod media_stream;
#[cfg(target_os = "linux")]
pub mod profile;
#[cfg(target_os = "linux")]
pub mod secure;
#[cfg(target_os = "linux")]
pub mod sync_engine;
pub mod sync_v1;
pub mod web;
pub type Result<T> = std::result::Result<T, &'static str>;
pub trait Safe<T> {
    fn safe(self, code: &'static str) -> Result<T>;
}
impl<T, E> Safe<T> for std::result::Result<T, E> {
    fn safe(self, code: &'static str) -> Result<T> {
        self.map_err(|_| code)
    }
}
#[cfg(target_os = "linux")]
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0; N];
    privatale_core::os_fill(&mut b).safe("E_ENTROPY")?;
    if b == [0; N] {
        return Err("E_ENTROPY");
    }
    Ok(b)
}
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
pub fn id(s: &str) -> Result<[u8; 16]> {
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("E_ID");
    }
    let mut out = [0; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).safe("E_ID")?;
    }
    if out == [0; 16] {
        return Err("E_ID");
    }
    Ok(out)
}

/// Network-order RFC9562 UUIDv4, from OS CSPRNG only.
#[cfg(target_os = "linux")]
pub fn uuid() -> Result<[u8; 16]> {
    let mut id = random::<16>()?;
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    Ok(id)
}
