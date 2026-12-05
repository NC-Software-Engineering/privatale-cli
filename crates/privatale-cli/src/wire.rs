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
    os::{
        fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    time::Duration,
};
use zeroize::{Zeroize, Zeroizing};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub show_sensitive: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_attachments: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_missing: bool,
    pub headless: bool,
    pub op: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    pub body: String,
    pub date: String,
    pub revision: Option<u64>,
    pub password: String,
    /// Attachment operations only (CONF-12): attachment id and MIME type.
    /// The file itself travels as a passed descriptor.
    #[serde(default)]
    pub attachment: String,
    #[serde(default)]
    pub mime: String,
    /// Explicit choice for an attachment or sync review.
    #[serde(default)]
    pub choice: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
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
            show_sensitive: false,
            no_attachments: false,
            allow_missing: false,
            headless: false,
            op: op.into(),
            module: String::new(),
            id: String::new(),
            parent: None,
            body: String::new(),
            date: String::new(),
            revision: None,
            password: String::new(),
            attachment: String::new(),
            mime: String::new(),
            choice: String::new(),
            sequence: None,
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

/// Like [`send`], with one file descriptor attached to the frame's first
/// bytes (`SCM_RIGHTS`): the CLI opens a user file, the agent never resolves
/// a user path (attachments, CONF-12).
pub fn send_with_fd<T: Serialize>(s: &mut UnixStream, value: &T, fd: BorrowedFd) -> Result<()> {
    let b = Zeroizing::new(serde_json::to_vec(value).safe("E_PROTOCOL")?);
    if b.len() > secure::MAX_FRAME {
        return Err("E_LIMIT");
    }
    let mut prefix = (b.len() as u32).to_be_bytes();
    let mut iov = libc::iovec {
        iov_base: prefix.as_mut_ptr().cast(),
        iov_len: prefix.len(),
    };
    // u64 alignment covers cmsghdr; one int fits in CMSG_SPACE(4) <= 24 bytes.
    let mut control = [0u64; 4];
    // SAFETY: the msghdr points at live local buffers for the whole call;
    // CMSG_* are evaluated on that buffer, which is large enough for one fd.
    let sent = unsafe {
        let space = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize;
        debug_assert!(space <= std::mem::size_of_val(&control));
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd.as_raw_fd());
        libc::sendmsg(s.as_raw_fd(), &msg, libc::MSG_NOSIGNAL)
    };
    if sent < 1 {
        return Err("E_IPC");
    }
    s.write_all(&prefix[sent as usize..]).safe("E_IPC")?;
    s.write_all(&b).safe("E_IPC")
}

/// Total frame deadline, not a resettable per-read timeout (slowloris safe).
/// A descriptor passed with the frame (at most one) is returned with it.
pub fn recv_deadline<T: serde::de::DeserializeOwned>(
    s: &mut UnixStream,
    deadline: std::time::Instant,
) -> Result<(T, Option<OwnedFd>)> {
    fn remaining(s: &UnixStream, deadline: std::time::Instant) -> Result<()> {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .ok_or("E_IPC")?;
        if remaining.is_zero() {
            return Err("E_IPC");
        }
        s.set_read_timeout(Some(remaining)).safe("E_IPC")
    }
    fn exact(s: &mut UnixStream, mut bytes: &mut [u8], deadline: std::time::Instant) -> Result<()> {
        while !bytes.is_empty() {
            remaining(s, deadline)?;
            let n = s.read(bytes).safe("E_IPC")?;
            if n == 0 {
                return Err("E_IPC");
            }
            bytes = &mut bytes[n..];
        }
        Ok(())
    }
    let mut n = [0; 4];
    remaining(s, deadline)?;
    let (first, fd) = recv_fd(s, &mut n)?;
    exact(s, &mut n[first..], deadline)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > secure::MAX_FRAME {
        return Err("E_LIMIT");
    }
    let mut bytes = Zeroizing::new(vec![0; n]);
    exact(s, &mut bytes, deadline)?;
    Ok((serde_json::from_slice(&bytes).safe("E_PROTOCOL")?, fd))
}

/// One `recvmsg` into `buf` that also accepts at most one passed descriptor
/// (close-on-exec). Anything else in the control data closes what arrived
/// and fails.
fn recv_fd(s: &UnixStream, buf: &mut [u8]) -> Result<(usize, Option<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u64; 8];
    // SAFETY: msghdr points at live local buffers; the kernel writes at most
    // msg_controllen bytes of control data, walked with CMSG_* below.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC);
        let mut fds = Vec::new();
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        let mut foreign = false;
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c);
                let len = (*c).cmsg_len as usize - (data as usize - c as usize);
                for i in 0..len / std::mem::size_of::<libc::c_int>() {
                    let fd = std::ptr::read_unaligned(data.cast::<libc::c_int>().add(i));
                    fds.push(OwnedFd::from_raw_fd(fd));
                }
            } else {
                foreign = true;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
        if n <= 0 || foreign || fds.len() > 1 || msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err("E_IPC");
        }
        Ok((n as usize, fds.pop()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Seek, os::fd::AsFd, time::Instant};

    #[test]
    fn a_descriptor_travels_with_its_frame_and_only_there() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        // SAFETY: a valid C string; the descriptor is owned by `file`.
        let fd = unsafe { libc::memfd_create(c"wire-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(b"synthetic attachment bytes").unwrap();
        let mut r = Request::new("attachment-add");
        r.id = "a".repeat(32);
        send_with_fd(&mut a, &r, file.as_fd()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let (got, passed) = recv_deadline::<Request>(&mut b, deadline).unwrap();
        assert_eq!(
            (got.op.as_str(), got.id.as_str()),
            ("attachment-add", r.id.as_str())
        );
        let mut passed = std::fs::File::from(passed.expect("descriptor"));
        passed.rewind().unwrap();
        let mut text = String::new();
        passed.read_to_string(&mut text).unwrap();
        assert_eq!(text, "synthetic attachment bytes");
        // A frame sent without a descriptor arrives without one.
        send(&mut a, &Request::new("status")).unwrap();
        let (got, none) = recv_deadline::<Request>(&mut b, deadline).unwrap();
        assert_eq!(got.op, "status");
        assert!(none.is_none());
    }
}
