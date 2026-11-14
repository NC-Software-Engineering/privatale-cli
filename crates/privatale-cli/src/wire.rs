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
//! Bounded per-connection framing. Secret request/response buffers are wiped.
use crate::{Result, Safe, secure};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub headless: bool,
    pub op: String,
    pub id: String,
    pub body: String,
    pub date: String,
    pub revision: Option<u64>,
    pub password: String,
    /// Account operations only: server URL, CA PEM, native token, recovery code.
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub ca: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub code: String,
}
impl Request {
    pub fn new(op: &str) -> Self {
        Self {
            version: 1,
            headless: false,
            op: op.into(),
            id: String::new(),
            body: String::new(),
            date: String::new(),
            revision: None,
            password: String::new(),
            server: String::new(),
            ca: String::new(),
            token: String::new(),
            code: String::new(),
        }
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        self.password.zeroize();
        self.body.zeroize();
        self.token.zeroize();
        self.code.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub version: u32,
    pub ok: bool,
    pub code: String,
    pub body: String,
    pub revision: Option<u64>,
}
impl Reply {
    pub fn success(body: String) -> Self {
        Self {
            version: 1,
            ok: true,
            code: String::new(),
            body,
            revision: None,
        }
    }
    pub fn failure(code: &str) -> Self {
        Self {
            version: 1,
            ok: false,
            code: code.into(),
            body: String::new(),
            revision: None,
        }
    }
}
impl Drop for Reply {
    fn drop(&mut self) {
        self.body.zeroize();
    }
}
pub fn configure(s: &UnixStream) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(2)))
        .safe("E_IPC")?;
    s.set_write_timeout(Some(Duration::from_secs(2)))
        .safe("E_IPC")?;
    secure::peer(s)
}
pub fn send<T: Serialize>(s: &mut UnixStream, value: &T) -> Result<()> {
    let b = Zeroizing::new(serde_json::to_vec(value).safe("E_PROTOCOL")?);
    if b.len() > secure::MAX_FRAME {
        return Err("E_LIMIT");
    }
    s.write_all(&(b.len() as u32).to_be_bytes()).safe("E_IPC")?;
    s.write_all(&b).safe("E_IPC")
}
pub fn recv<T: serde::de::DeserializeOwned>(s: &mut UnixStream) -> Result<T> {
    let mut n = [0; 4];
    s.read_exact(&mut n).safe("E_IPC")?;
    let n = u32::from_be_bytes(n) as usize;
    if n > secure::MAX_FRAME {
        return Err("E_LIMIT");
    }
    let mut b = Zeroizing::new(vec![0; n]);
    s.read_exact(&mut b).safe("E_IPC")?;
    serde_json::from_slice(&b).safe("E_PROTOCOL")
}

/// Total frame deadline, not a resettable per-read timeout (slowloris safe).
pub fn recv_deadline<T: serde::de::DeserializeOwned>(
    s: &mut UnixStream,
    deadline: std::time::Instant,
) -> Result<T> {
    fn exact(s: &mut UnixStream, mut bytes: &mut [u8], deadline: std::time::Instant) -> Result<()> {
        while !bytes.is_empty() {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or("E_IPC")?;
            if remaining.is_zero() {
                return Err("E_IPC");
            }
            s.set_read_timeout(Some(remaining)).safe("E_IPC")?;
            let n = s.read(bytes).safe("E_IPC")?;
            if n == 0 {
                return Err("E_IPC");
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }
    let mut n = [0; 4];
    exact(s, &mut n, deadline)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > secure::MAX_FRAME {
        return Err("E_LIMIT");
    }
    let mut bytes = Zeroizing::new(vec![0; n]);
    exact(s, &mut bytes, deadline)?;
    serde_json::from_slice(&bytes).safe("E_PROTOCOL")
}
