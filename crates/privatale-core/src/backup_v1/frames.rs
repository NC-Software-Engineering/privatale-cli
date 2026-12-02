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
//! Authenticated, bounded-memory transport for the logical backup stream.
use crate::{amk_v1::hkdf_key, padded_len, recovery_v1};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{AeadInOut, KeyInit},
};
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256 as X,
};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

pub const HEADER_LEN: usize = 53;
pub const RECORD_LEN: usize = 64 * 1024;
const TAG: usize = RECORD_LEN - 16;
// Clear flag, encrypted used length, payload, encrypted count, tag.
const DATA: usize = 5;
const COUNT: usize = TAG - 8;
const CAP: usize = COUNT - DATA;
const INFO: &[u8] = b"privatale/backup/v1/hpke";
const EXPORT: &[u8] = b"privatale/backup/v1/content";

#[derive(Debug)]
pub enum FrameError {
    Format,
    Authentication,
    Limit,
    Io(io::Error),
}
impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Format => f.write_str("invalid backup frame"),
            Self::Authentication => f.write_str("backup authentication failed"),
            Self::Limit => f.write_str("backup size limit exceeded"),
            Self::Io(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for FrameError {}
impl FrameError {
    /// Recover the original frame failure after using a standard Read/Write adapter.
    pub fn from_io(e: io::Error) -> Self {
        if e.get_ref().is_some_and(|cause| cause.is::<Self>()) {
            return *e.into_inner().unwrap().downcast::<Self>().unwrap();
        }
        match e.kind() {
            io::ErrorKind::UnexpectedEof => Self::Format,
            _ => Self::Io(e),
        }
    }
}
impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        Self::from_io(e)
    }
}
fn records(logical_bytes: u64) -> Result<u64, FrameError> {
    let base = (logical_bytes / CAP as u64 + 1)
        .checked_mul(RECORD_LEN as u64)
        .ok_or(FrameError::Limit)?;
    Ok(padded_len(base)
        .ok_or(FrameError::Limit)?
        .div_ceil(RECORD_LEN as u64))
}

struct Stream {
    header: [u8; HEADER_LEN],
    cipher: XChaCha20Poly1305,
    nonce_prefix: Zeroizing<[u8; 32]>,
    index: u64,
    wire: Zeroizing<Vec<u8>>,
}
impl Stream {
    fn new(header: [u8; HEADER_LEN], key: &[u8; 32]) -> Self {
        Self {
            header,
            cipher: XChaCha20Poly1305::new(key.into()),
            nonce_prefix: hkdf_key(key, None, b"privatale/backup/v1/nonce-prefix"),
            index: 0,
            wire: Zeroizing::new(vec![0; RECORD_LEN]),
        }
    }
    fn params(&self) -> ([u8; 24], [u8; HEADER_LEN + 9]) {
        let mut nonce = [0; 24];
        nonce[..16].copy_from_slice(&self.nonce_prefix[..16]);
        nonce[16..].copy_from_slice(&self.index.to_le_bytes());
        let mut aad = [0; HEADER_LEN + 9];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&self.index.to_le_bytes());
        aad[HEADER_LEN + 8] = self.wire[0];
        (nonce, aad)
    }
}
fn prefix(id: &[u8; 16]) -> [u8; HEADER_LEN] {
    let mut h = [0; HEADER_LEN];
    h[..5].copy_from_slice(b"PTB1\x01");
    h[5..21].copy_from_slice(id);
    h
}

pub struct FrameWriter<W> {
    out: W,
    stream: Stream,
    used: usize,
    logical: u64,
    failed: bool,
}
impl<W: Write> FrameWriter<W> {
    pub fn new(
        mut out: W,
        id: &[u8; 16],
        keys: &recovery_v1::BackupWriterKeys,
        rng: &mut impl rand_core::CryptoRng,
    ) -> Result<Self, FrameError> {
        let pk =
            <X as Kem>::PublicKey::from_bytes(&keys.recipient).map_err(|_| FrameError::Format)?;
        let bundle = PskBundle::new(&*keys.psk, id).map_err(|_| FrameError::Format)?;
        let (enc, ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X>(
            &OpModeS::Psk(bundle),
            &pk,
            INFO,
            rng,
        )
        .map_err(|_| FrameError::Authentication)?;
        let mut key = Zeroizing::new([0; 32]);
        ctx.export(EXPORT, key.as_mut())
            .map_err(|_| FrameError::Authentication)?;
        let mut header = prefix(id);
        header[21..].copy_from_slice(&enc.to_bytes());
        out.write_all(&header)?;
        Ok(Self {
            out,
            stream: Stream::new(header, &key),
            used: 0,
            logical: 0,
            failed: false,
        })
    }
    fn emit(&mut self, last: bool) -> Result<(), FrameError> {
        let s = &mut self.stream;
        let next = s.index.checked_add(1).ok_or(FrameError::Limit)?;
        s.wire[0] = u8::from(last);
        s.wire[1..DATA].copy_from_slice(&(self.used as u32).to_le_bytes());
        if last {
            s.wire[COUNT..TAG].copy_from_slice(&next.to_le_bytes());
        }
        let (nonce, aad) = s.params();
        let tag = s
            .cipher
            .encrypt_inout_detached((&nonce).into(), &aad, (&mut s.wire[1..TAG]).into())
            .map_err(|_| FrameError::Authentication)?;
        s.wire[TAG..].copy_from_slice(&tag);
        self.out.write_all(&s.wire)?;
        s.index = next;
        s.wire.fill(0);
        self.used = 0;
        Ok(())
    }
    pub fn finish(mut self) -> Result<(), FrameError> {
        if self.failed {
            return Err(FrameError::Format);
        }
        let count = records(self.logical)?;
        while self.stream.index < count {
            self.emit(self.stream.index + 1 == count)?;
        }
        self.out.flush()?;
        Ok(())
    }
}
impl<W: Write> Write for FrameWriter<W> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other(FrameError::Format));
        }
        let n = (CAP - self.used).min(input.len());
        self.logical = self
            .logical
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other(FrameError::Limit))?;
        self.stream.wire[DATA + self.used..DATA + self.used + n].copy_from_slice(&input[..n]);
        self.used += n;
        if self.used == CAP {
            self.emit(false).map_err(|e| {
                self.failed = true;
                io::Error::other(e)
            })?;
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

pub(super) fn read_header(mut input: impl Read) -> Result<[u8; HEADER_LEN], FrameError> {
    let mut h = [0; HEADER_LEN];
    input.read_exact(&mut h)?;
    if &h[..5] != b"PTB1\x01" {
        return Err(FrameError::Format);
    }
    Ok(h)
}

pub struct FrameReader<R> {
    input: R,
    stream: Stream,
    available: std::ops::Range<usize>,
    logical: u64,
    padding: bool,
    done: bool,
    failed: bool,
}
impl<R: Read> FrameReader<R> {
    pub fn new(mut input: R, code: &[u8; 32]) -> Result<Self, FrameError> {
        let h = read_header(&mut input)?;
        let id: &[u8; 16] = (&h[5..21]).try_into().unwrap();
        let secret = recovery_v1::recipient_secret(code, id);
        let sk =
            <X as Kem>::PrivateKey::from_bytes(&*secret).map_err(|_| FrameError::Authentication)?;
        let psk = hkdf_key(code, Some(id), b"privatale/backup/v1/psk");
        let bundle = PskBundle::new(&*psk, id).map_err(|_| FrameError::Format)?;
        let enc = <X as Kem>::EncappedKey::from_bytes(&h[21..]).map_err(|_| FrameError::Format)?;
        let ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X>(
            &OpModeR::Psk(bundle),
            &sk,
            &enc,
            INFO,
        )
        .map_err(|_| FrameError::Authentication)?;
        let mut key = Zeroizing::new([0; 32]);
        ctx.export(EXPORT, key.as_mut())
            .map_err(|_| FrameError::Authentication)?;
        Ok(Self {
            input,
            stream: Stream::new(h, &key),
            available: 0..0,
            logical: 0,
            padding: false,
            done: false,
            failed: false,
        })
    }
    fn load(&mut self) -> Result<(), FrameError> {
        let s = &mut self.stream;
        self.input.read_exact(&mut s.wire)?;
        let last = match s.wire[0] {
            0 => false,
            1 => true,
            _ => return Err(FrameError::Format),
        };
        let (nonce, aad) = s.params();
        let (body, tag) = s.wire.split_at_mut(TAG);
        s.cipher
            .decrypt_inout_detached(
                (&nonce).into(),
                &aad,
                (&mut body[1..]).into(),
                (&*tag).try_into().unwrap(),
            )
            .map_err(|_| FrameError::Authentication)?;
        let n = u32::from_le_bytes(body[1..DATA].try_into().unwrap()) as usize;
        let total = u64::from_le_bytes(body[COUNT..].try_into().unwrap());
        if n > CAP || (self.padding && n != 0) || body[DATA + n..COUNT].iter().any(|&b| b != 0) {
            return Err(FrameError::Format);
        }
        self.logical = self
            .logical
            .checked_add(n as u64)
            .ok_or(FrameError::Limit)?;
        s.index = s.index.checked_add(1).ok_or(FrameError::Limit)?;
        self.padding |= n < CAP;
        if last {
            if n == CAP || total != s.index || records(self.logical)? != total {
                return Err(FrameError::Format);
            }
            let mut byte = [0];
            loop {
                match self.input.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => return Err(FrameError::Format),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            self.done = true;
        } else if total != 0 || (self.padding && s.index >= records(self.logical)?) {
            return Err(FrameError::Format);
        }
        self.available = DATA..DATA + n;
        Ok(())
    }
    /// Verifies the canonical final record and physical EOF. Remaining logical bytes are invalid.
    pub fn finish(mut self) -> Result<(), FrameError> {
        if self.read(&mut [0])? != 0 {
            return Err(FrameError::Format);
        }
        Ok(())
    }
}
impl<R: Read> Read for FrameReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other(FrameError::Format));
        }
        if out.is_empty() {
            return Ok(0);
        }
        while self.available.is_empty() {
            if self.done {
                return Ok(0);
            }
            self.load().map_err(|e| {
                self.failed = true;
                io::Error::other(e)
            })?;
        }
        let n = out.len().min(self.available.len());
        let start = self.available.start;
        out[..n].copy_from_slice(&self.stream.wire[start..start + n]);
        self.available.start += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Fixed KEM coins solely for reproducible synthetic protocol tests.
    struct Fixture;
    impl rand_core::TryRng for Fixture {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(42)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(42)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(42);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Fixture {}

    #[test]
    fn genuine_hpke_base_sender_cannot_authenticate_an_archive() {
        let id = [5; 16];
        let code = [6; 32];
        let keys = recovery_v1::writer_keys(&code, &id).unwrap();
        let pk = <X as Kem>::PublicKey::from_bytes(&keys.recipient).unwrap();
        let (enc, ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X>(
            &OpModeS::Base,
            &pk,
            INFO,
            &mut Fixture,
        )
        .unwrap();
        let mut key = Zeroizing::new([0; 32]);
        ctx.export(EXPORT, key.as_mut()).unwrap();
        let mut h = prefix(&id);
        h[21..].copy_from_slice(&enc.to_bytes());
        let mut wire = h.to_vec();
        // A forger with only the public key builds otherwise canonical records.
        let mut writer = FrameWriter {
            out: &mut wire,
            stream: Stream::new(h, &key),
            used: 0,
            logical: 0,
            failed: false,
        };
        writer.write_all(b"synthetic").unwrap();
        writer.finish().unwrap();
        let mut reader = FrameReader::new(&*wire, &code).unwrap();
        let e = reader.read_exact(&mut [0]).unwrap_err();
        assert!(matches!(FrameError::from_io(e), FrameError::Authentication));
    }

    #[test]
    fn finish_checks_remaining_logical_data_and_physical_trailing_bytes() {
        let code = [1; 32];
        let id = [2; 16];
        let keys = recovery_v1::writer_keys(&code, &id).unwrap();
        let mut wire = Vec::new();
        let mut w = FrameWriter::new(&mut wire, &id, &keys, &mut Fixture).unwrap();
        w.write_all(&[1]).unwrap();
        w.finish().unwrap();
        let digest: String = crate::sha256(&wire)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            include_str!("../../../../test-vectors/backup-frame-v1.sha256").trim()
        );
        assert!(matches!(
            FrameReader::new(&*wire, &code).unwrap().finish(),
            Err(FrameError::Format)
        ));
        let mut r = FrameReader::new(&*wire, &code).unwrap();
        r.read_exact(&mut [0]).unwrap();
        r.finish().unwrap();
        wire.push(0);
        let mut r = FrameReader::new(&*wire, &code).unwrap();
        assert!(matches!(
            FrameError::from_io(r.read_exact(&mut [0]).unwrap_err()),
            FrameError::Format
        ));
    }

    #[test]
    fn padme_rounds_whole_stream_and_keeps_record_alignment() {
        assert_eq!(records(0).unwrap(), 1);
        assert_eq!(records(CAP as u64).unwrap(), 2);
        assert_eq!(records(63 * CAP as u64).unwrap(), 64);
        assert_eq!(records(64 * CAP as u64).unwrap(), 66);
        assert!(records(u64::MAX).is_err());
    }
}
