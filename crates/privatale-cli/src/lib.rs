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
//! Experimental Linux local CLI and agent. No remote authentication or HTTP transport.
#![cfg(target_os = "linux")]
mod access;
mod account;
mod agent;
mod calendar;
mod finance;
pub use privatale_sync::keyring;
// Key material must not pass through glibc's userspace getrandom cache, which
// lives in a kernel-droppable mapping the agent cannot mlock (memory_lock.rs).
// rustdoc --test does not receive target rustflags; doctests link the getrandom
// rlib that cargo already compiled with the raw backend.
#[cfg(all(
    target_os = "linux",
    not(getrandom_backend = "linux_raw"),
    not(doctest)
))]
compile_error!("build with --cfg getrandom_backend=\"linux_raw\" (see .cargo/config.toml)");

pub mod cli;
pub use privatale_sync::media;
mod memory_lock;
mod profile;
mod secret_service;
mod secure;
pub use privatale_sync::sync_engine;
pub use privatale_sync::sync_v1;
mod wire;
pub use privatale_sync::{Result, Safe, hex, id, random, uuid};
