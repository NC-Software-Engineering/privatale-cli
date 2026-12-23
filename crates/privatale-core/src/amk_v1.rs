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
//! Synthetic P1 AMK envelopes. Base HPKE (`PTK1`) does NOT authenticate a
//! sender. `PTK2` (AMK version 2 and later) is HPKE mode_psk with a PSK
//! derived from the previous AMK version, so only a holder of that version can
//! produce one (sync-v1 §6.1). No enrollment, persistence or password policy is
//! implemented here.
use crate::sync_item_v1::Error;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256,
};
use sha2::Sha256;
use zeroize::Zeroizing;
type X = X25519HkdfSha256;

#[derive(Clone, Debug)]
pub struct Context {
    pub owner_id: [u8; 16],
    pub envelope_id: [u8; 16],
    pub amk_version: u32,
    pub format_version: u32,
}
impl Context {
    pub fn bytes(&self) -> Result<Vec<u8>, Error> {
        if self.amk_version == 0 || self.format_version != 1 {
            return Err(Error::InvalidContext);
        }
        let mut b = self.owner_id.to_vec();
        b.extend(self.envelope_id);
        b.extend(self.amk_version.to_le_bytes());
        b.extend(self.format_version.to_le_bytes());
        Ok(b)
    }
}
fn domain(name: &str, context: &Context) -> Result<Vec<u8>, Error> {
    let mut b = format!("privatale/amk/{name}/v1\0").into_bytes();
    b.extend(context.bytes()?);
    Ok(b)
}
pub fn plaintext(amk: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let mut p = Zeroizing::new(vec![0; 256]);
    p[..4].copy_from_slice(b"PTA1");
    p[4..36].copy_from_slice(amk);
    p
}
fn parse(p: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if p.len() != 256 || &p[..4] != b"PTA1" || p[36..].iter().any(|b| *b != 0) {
        return Err(Error::InvalidFrame);
    }
    Ok(Zeroizing::new(p[4..36].try_into().unwrap()))
}
pub fn hkdf_key(secret: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(salt, secret)
        .expand(info, k.as_mut())
        .expect("32 bytes");
    k
}
fn encrypt(k: &[u8; 32], nonce: &[u8; 24], aad: &[u8], amk: &[u8; 32]) -> Result<Vec<u8>, Error> {
    XChaCha20Poly1305::new(k.into())
        .encrypt(
            nonce.into(),
            Payload {
                msg: &plaintext(amk),
                aad,
            },
        )
        .map_err(|_| Error::Authentication)
}
fn decrypt(
    k: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let p = Zeroizing::new(
        XChaCha20Poly1305::new(k.into())
            .decrypt(nonce.into(), Payload { msg: ct, aad })
            .map_err(|_| Error::Authentication)?,
    );
    parse(&p)
}
fn device_data(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    header: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    labelled_device_data(("device/aad", "device/hpke"), c, device, pk, header)
}
fn labelled_device_data(
    (aad, hpke): (&str, &str),
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    header: Option<&[u8]>,
) -> Result<Vec<u8>, Error> {
    let mut b = domain(if header.is_some() { aad } else { hpke }, c)?;
    b.extend(device);
    b.extend(pk);
    if let Some(h) = header {
        b.extend(h);
    }
    Ok(b)
}
// HPKE requests exactly one 32-byte IKM. It is prefilled fallibly before entering
// the infallible library interface. No repeated bytes/PRNG fallback on exhaustion.
pub(crate) struct Coins {
    bytes: Zeroizing<[u8; 32]>,
    used: bool,
}
#[cfg(all(feature = "documents", target_os = "linux"))]
impl Coins {
    pub(crate) fn from_os() -> Result<Self, Error> {
        Self::with_entropy(&mut os_fill)
    }
}
#[cfg(feature = "documents")]
impl Coins {
    pub(crate) fn with_entropy(fill: &mut crate::EntropySource<'_>) -> Result<Self, Error> {
        Ok(Self {
            bytes: fresh::<32>(fill)?,
            used: false,
        })
    }
}
impl rand_core::TryRng for Coins {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        panic!("unexpected HPKE randomness request")
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        panic!("unexpected HPKE randomness request")
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        assert!(!self.used && dst.len() == 32);
        dst.copy_from_slice(&*self.bytes);
        self.used = true;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Coins {}
/// Deterministic public fixture interface ONLY. Normal callers use device_seal.
pub(crate) fn fixture_device_seal(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
    ikm: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let info = device_data(c, device, pk, None)?;
    let pkx = <X as Kem>::PublicKey::from_bytes(pk).map_err(|_| Error::InvalidContext)?;
    let mut rng = Coins {
        bytes: Zeroizing::new(*ikm),
        used: false,
    };
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X>(
        &OpModeS::Base,
        &pkx,
        &info,
        &mut rng,
    )
    .map_err(|_| Error::Authentication)?;
    let mut h = b"PTK1".to_vec();
    h.extend(enc.to_bytes());
    let aad = device_data(c, device, pk, Some(&h))?;
    h.extend(
        ctx.seal(&plaintext(amk), &aad)
            .map_err(|_| Error::Authentication)?,
    );
    Ok(h)
}
/// X25519 public key of a device private key (for envelope recipients).
pub fn device_public_key(sk: &[u8; 32]) -> Result<[u8; 32], Error> {
    let sk = <X as Kem>::PrivateKey::from_bytes(sk).map_err(|_| Error::InvalidContext)?;
    Ok(X::sk_to_pk(&sk)
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("32-byte X25519 key"))
}
pub fn device_open(
    c: &Context,
    device: &[u8; 16],
    sk: &[u8; 32],
    envelope: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if envelope.len() != 308 || &envelope[..4] != b"PTK1" {
        return Err(Error::InvalidEnvelope);
    }
    let sk = <X as Kem>::PrivateKey::from_bytes(sk).map_err(|_| Error::InvalidContext)?;
    let pk: [u8; 32] = X::sk_to_pk(&sk).to_bytes().as_slice().try_into().unwrap();
    let info = device_data(c, device, &pk, None)?;
    let aad = device_data(c, device, &pk, Some(&envelope[..36]))?;
    let enc = <X as Kem>::EncappedKey::from_bytes(&envelope[4..36])
        .map_err(|_| Error::InvalidEnvelope)?;
    let mut ctx =
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X>(&OpModeR::Base, &sk, &enc, &info)
            .map_err(|_| Error::Authentication)?;
    let p = Zeroizing::new(
        ctx.open(&envelope[36..], &aad)
            .map_err(|_| Error::Authentication)?,
    );
    parse(&p)
}
const CHAINED: (&str, &str) = ("device-psk/aad", "device-psk/hpke");
/// PSK and PSK id of a `PTK2` envelope: bound to the envelope context and to
/// the previous AMK version, which the sender and the recipient both hold.
fn chained_psk(c: &Context, previous: &[u8; 32]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    if c.amk_version < 2 {
        return Err(Error::InvalidContext);
    }
    let psk = hkdf_key(previous, None, &domain("device-psk/key", c)?);
    let mut id = b"privatale/amk/previous-version/v1\0".to_vec();
    id.extend((c.amk_version - 1).to_le_bytes());
    Ok((psk, id))
}
/// Deterministic public fixture interface ONLY. Normal callers use
/// `chained_device_seal`.
pub(crate) fn fixture_chained_device_seal(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
    previous: &[u8; 32],
    ikm: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let info = labelled_device_data(CHAINED, c, device, pk, None)?;
    let pkx = <X as Kem>::PublicKey::from_bytes(pk).map_err(|_| Error::InvalidContext)?;
    let (psk, id) = chained_psk(c, previous)?;
    let bundle = PskBundle::new(&*psk, &id).map_err(|_| Error::InvalidContext)?;
    let mut rng = Coins {
        bytes: Zeroizing::new(*ikm),
        used: false,
    };
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X>(
        &OpModeS::Psk(bundle),
        &pkx,
        &info,
        &mut rng,
    )
    .map_err(|_| Error::Authentication)?;
    let mut h = b"PTK2".to_vec();
    h.extend(enc.to_bytes());
    let aad = labelled_device_data(CHAINED, c, device, pk, Some(&h))?;
    h.extend(
        ctx.seal(&plaintext(amk), &aad)
            .map_err(|_| Error::Authentication)?,
    );
    Ok(h)
}
/// Open a `PTK2` envelope of AMK version `c.amk_version` with this device's
/// private key and the AMK of the previous version. A forged envelope (one
/// made without that AMK) fails here.
pub fn chained_device_open(
    c: &Context,
    device: &[u8; 16],
    sk: &[u8; 32],
    envelope: &[u8],
    previous: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if envelope.len() != 308 || &envelope[..4] != b"PTK2" {
        return Err(Error::InvalidEnvelope);
    }
    let sk = <X as Kem>::PrivateKey::from_bytes(sk).map_err(|_| Error::InvalidContext)?;
    let pk: [u8; 32] = X::sk_to_pk(&sk).to_bytes().as_slice().try_into().unwrap();
    let info = labelled_device_data(CHAINED, c, device, &pk, None)?;
    let aad = labelled_device_data(CHAINED, c, device, &pk, Some(&envelope[..36]))?;
    let (psk, id) = chained_psk(c, previous)?;
    let bundle = PskBundle::new(&*psk, &id).map_err(|_| Error::InvalidContext)?;
    let enc = <X as Kem>::EncappedKey::from_bytes(&envelope[4..36])
        .map_err(|_| Error::InvalidEnvelope)?;
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X>(
        &OpModeR::Psk(bundle),
        &sk,
        &enc,
        &info,
    )
    .map_err(|_| Error::Authentication)?;
    let p = Zeroizing::new(
        ctx.open(&envelope[36..], &aad)
            .map_err(|_| Error::Authentication)?,
    );
    parse(&p)
}
/// Deterministic fixture interface, NOT an entropy-generating wrapper.
pub(crate) fn fixture_recovery_seal(
    c: &Context,
    secret: &[u8; 32],
    amk: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, Error> {
    let k = hkdf_key(secret, None, &domain("recovery/key", c)?);
    let mut h = b"PTR1".to_vec();
    h.extend(nonce);
    let mut aad = domain("recovery/aad", c)?;
    aad.extend(&h);
    h.extend(encrypt(&k, nonce, &aad, amk)?);
    Ok(h)
}
pub fn recovery_open(
    c: &Context,
    secret: &[u8; 32],
    e: &[u8],
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if e.len() != 300 || &e[..4] != b"PTR1" {
        return Err(Error::InvalidEnvelope);
    }
    let k = hkdf_key(secret, None, &domain("recovery/key", c)?);
    let mut aad = domain("recovery/aad", c)?;
    aad.extend(&e[..28]);
    decrypt(&k, e[4..28].try_into().unwrap(), &aad, &e[28..])
}
fn password_valid(password: &[u8], t: u32) -> Result<(), Error> {
    if password.is_empty()
        || password.len() > 1024
        || core::str::from_utf8(password).is_err()
        || ![3, 4].contains(&t)
    {
        return Err(Error::InvalidContext);
    }
    Ok(())
}
pub fn password_key(
    c: &Context,
    password: &[u8],
    salt: &[u8; 16],
    t: u32,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let info = domain("password/key", c)?;
    let raw = password_raw_key(password, salt, t)?;
    Ok(hkdf_key(&*raw, None, &info))
}

fn password_raw_key(
    password: &[u8],
    salt: &[u8; 16],
    t: u32,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    password_valid(password, t)?;
    let mut raw = Zeroizing::new([0; 32]);
    // Library's allocating convenience method frees but does not wipe the arena.
    // Own the fixed allowlisted arena so all 64 MiB are wiped on every return.
    let mut memory = Zeroizing::new(Vec::new());
    memory
        .try_reserve_exact(65536)
        .map_err(|_| Error::TooLarge)?;
    memory.resize(65536, argon2::Block::default());
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65536, t, 1, Some(32)).map_err(|_| Error::InvalidContext)?,
    )
    .hash_password_into_with_memory(password, salt, raw.as_mut(), &mut memory)
    .map_err(|_| Error::InvalidContext)?;
    Ok(raw)
}
/// t=3 default, t=4 explicit upgrade. Deterministic fixture/browser entropy boundary only.
pub(crate) fn fixture_password_seal(
    c: &Context,
    password: &[u8],
    amk: &[u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 24],
    t: u32,
) -> Result<Vec<u8>, Error> {
    let k = password_key(c, password, salt, t)?;
    seal_password_with_key(c, &k, amk, salt, nonce, t)
}

fn seal_password_with_key(
    c: &Context,
    k: &[u8; 32],
    amk: &[u8; 32],
    salt: &[u8; 16],
    nonce: &[u8; 24],
    t: u32,
) -> Result<Vec<u8>, Error> {
    let mut h = b"PTW1".to_vec();
    h.extend(salt);
    h.extend(65536u32.to_le_bytes());
    h.extend(t.to_le_bytes());
    h.extend(1u32.to_le_bytes());
    h.extend(nonce);
    let mut aad = domain("password/aad", c)?;
    aad.extend(&h);
    h.extend(encrypt(k, nonce, &aad, amk)?);
    Ok(h)
}
pub fn password_open(c: &Context, password: &[u8], e: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    if e.len() != 328 || &e[..4] != b"PTW1" {
        return Err(Error::InvalidEnvelope);
    }
    // Reject all unapproved memory/lane/time tuples BEFORE invoking Argon2.
    let m = u32::from_le_bytes(e[20..24].try_into().unwrap());
    let t = u32::from_le_bytes(e[24..28].try_into().unwrap());
    let p = u32::from_le_bytes(e[28..32].try_into().unwrap());
    if m != 65536 || p != 1 || ![3, 4].contains(&t) {
        return Err(Error::InvalidContext);
    }
    let k = password_key(c, password, e[4..20].try_into().unwrap(), t)?;
    let mut aad = domain("password/aad", c)?;
    aad.extend(&e[..56]);
    decrypt(&k, e[32..56].try_into().unwrap(), &aad, &e[56..])
}
fn fresh<const N: usize>(fill: &mut crate::EntropySource<'_>) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut b = Zeroizing::new([0; N]);
    fill(b.as_mut())?;
    if b.iter().all(|&x| x == 0) {
        return Err(Error::EntropyUnavailable);
    }
    Ok(b)
}
#[cfg(target_os = "linux")]
use crate::os_fill;
#[cfg(target_os = "linux")]
pub fn device_seal(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    device_seal_with_entropy(c, device, pk, amk, &mut os_fill)
}
pub fn device_seal_with_entropy(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    c.bytes()?;
    let coins = fresh::<32>(fill)?;
    fixture_device_seal(c, device, pk, amk, &coins)
}
#[cfg(target_os = "linux")]
pub fn chained_device_seal(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
    previous: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    chained_device_seal_with_entropy(c, device, pk, amk, previous, &mut os_fill)
}
pub fn chained_device_seal_with_entropy(
    c: &Context,
    device: &[u8; 16],
    pk: &[u8; 32],
    amk: &[u8; 32],
    previous: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    c.bytes()?;
    let coins = fresh::<32>(fill)?;
    fixture_chained_device_seal(c, device, pk, amk, previous, &coins)
}
#[cfg(target_os = "linux")]
pub fn recovery_seal(c: &Context, secret: &[u8; 32], amk: &[u8; 32]) -> Result<Vec<u8>, Error> {
    recovery_seal_with_entropy(c, secret, amk, &mut os_fill)
}
pub fn recovery_seal_with_entropy(
    c: &Context,
    secret: &[u8; 32],
    amk: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    c.bytes()?;
    let nonce = fresh::<24>(fill)?;
    fixture_recovery_seal(c, secret, amk, &nonce)
}
#[cfg(target_os = "linux")]
pub fn password_seal(
    c: &Context,
    password: &[u8],
    amk: &[u8; 32],
    upgrade: bool,
) -> Result<Vec<u8>, Error> {
    password_seal_with_entropy(c, password, amk, upgrade, &mut os_fill)
}

/// One PTW1 wrapping operation prepared before the caller locks all future
/// mappings. The 64 MiB Argon2 arena is wiped and released before returning.
/// Only afterwards can the caller bind the wrap to an authenticated context
/// without holding that arena while entering the protected restore worker.
#[cfg(target_os = "linux")]
pub struct PreparedPasswordWrap {
    salt: Zeroizing<[u8; 16]>,
    nonce: Zeroizing<[u8; 24]>,
    raw: Zeroizing<[u8; 32]>,
}

#[cfg(target_os = "linux")]
impl PreparedPasswordWrap {
    pub fn new(password: &[u8]) -> Result<Self, Error> {
        let salt = fresh::<16>(&mut os_fill)?;
        let nonce = fresh::<24>(&mut os_fill)?;
        let raw = password_raw_key(password, &salt, 3)?;
        Ok(Self { salt, nonce, raw })
    }

    pub fn seal(self, c: &Context, value: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let key = hkdf_key(&*self.raw, None, &domain("password/key", c)?);
        seal_password_with_key(c, &key, value, &self.salt, &self.nonce, 3)
    }
}
pub fn password_seal_with_entropy(
    c: &Context,
    password: &[u8],
    amk: &[u8; 32],
    upgrade: bool,
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    let t = if upgrade { 4 } else { 3 };
    c.bytes()?;
    password_valid(password, t)?;
    let salt = fresh::<16>(fill)?;
    let nonce = fresh::<24>(fill)?;
    fixture_password_seal(c, password, amk, &salt, &nonce, t)
}
/// RFC 9180 PTP1 transport; callers construct the canonical context per device-takeover-v1.
#[cfg(target_os = "linux")]
pub fn p16_seal(pk: &[u8; 32], context: &[u8], proof: &[u8; 32]) -> Result<Vec<u8>, Error> {
    p16_seal_with_entropy(pk, context, proof, &mut os_fill)
}
pub fn p16_seal_with_entropy(
    pk: &[u8; 32],
    context: &[u8],
    proof: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Vec<u8>, Error> {
    let info = [b"privatale/p16/proof/v1\0".as_slice(), context].concat();
    let pk = <X as Kem>::PublicKey::from_bytes(pk).map_err(|_| Error::InvalidContext)?;
    let mut rng = Coins {
        bytes: fresh::<32>(fill)?,
        used: false,
    };
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, X>(
        &OpModeS::Base,
        &pk,
        &info,
        &mut rng,
    )
    .map_err(|_| Error::Authentication)?;
    let mut frame = b"PTP1".to_vec();
    frame.extend(enc.to_bytes());
    frame.extend(ctx.seal(proof, &frame).map_err(|_| Error::Authentication)?);
    Ok(frame)
}
pub fn p16_open(sk: &[u8; 32], context: &[u8], frame: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    if frame.len() != 84 || &frame[..4] != b"PTP1" {
        return Err(Error::InvalidEnvelope);
    }
    let info = [b"privatale/p16/proof/v1\0".as_slice(), context].concat();
    let sk = <X as Kem>::PrivateKey::from_bytes(sk).map_err(|_| Error::InvalidContext)?;
    let enc =
        <X as Kem>::EncappedKey::from_bytes(&frame[4..36]).map_err(|_| Error::InvalidEnvelope)?;
    let mut ctx =
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X>(&OpModeR::Base, &sk, &enc, &info)
            .map_err(|_| Error::Authentication)?;
    ctx.open(&frame[36..], &frame[..36])
        .map(Zeroizing::new)
        .map_err(|_| Error::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entropy_failure_and_partial_write() {
        let c = Context {
            owner_id: [1; 16],
            envelope_id: [2; 16],
            amk_version: 1,
            format_version: 1,
        };
        for partial in [false, true] {
            let mut fail = |b: &mut [u8]| {
                if partial {
                    b[0] = 9;
                }
                Err(Error::EntropyUnavailable)
            };
            assert!(recovery_seal_with_entropy(&c, &[1; 32], &[2; 32], &mut fail).is_err());
            assert!(password_seal_with_entropy(&c, b"pass", &[2; 32], false, &mut fail).is_err());
            let pk = device_public_key(&[3; 32]).unwrap();
            assert_eq!(
                device_seal_with_entropy(&c, &[4; 16], &pk, &[1; 32], &mut fail),
                Err(Error::EntropyUnavailable)
            );
            assert_eq!(
                p16_seal_with_entropy(&pk, b"test", &[2; 32], &mut fail),
                Err(Error::EntropyUnavailable)
            );
        }
        let mut calls = 0;
        let mut fail_second = |b: &mut [u8]| {
            calls += 1;
            b.fill(7);
            if calls == 2 {
                Err(Error::EntropyUnavailable)
            } else {
                Ok(())
            }
        };
        assert!(
            password_seal_with_entropy(&c, b"pass", &[2; 32], false, &mut fail_second).is_err()
        );
        assert_eq!(calls, 2);
    }
    #[test]
    fn chained_envelopes_need_the_previous_amk() {
        let sk = [3u8; 32];
        let pk = device_public_key(&sk).unwrap();
        let (dev, amk, previous) = ([4; 16], [5; 32], [6; 32]);
        let c = Context {
            owner_id: [1; 16],
            envelope_id: [2; 16],
            amk_version: 2,
            format_version: 1,
        };
        let e = chained_device_seal_with_entropy(&c, &dev, &pk, &amk, &previous, &mut |buf| {
            buf.fill(7);
            Ok(())
        })
        .unwrap();
        assert_eq!(e.len(), 308);
        assert_eq!(
            *chained_device_open(&c, &dev, &sk, &e, &previous).unwrap(),
            amk
        );
        // Without the previous AMK nothing opens: a wrong one, or a Base-mode
        // envelope relabelled as PTK2 (what a server can make from public data).
        assert!(chained_device_open(&c, &dev, &sk, &e, &[9; 32]).is_err());
        let mut forged = fixture_device_seal(&c, &dev, &pk, &amk, &[7; 32]).unwrap();
        assert!(chained_device_open(&c, &dev, &sk, &forged, &previous).is_err());
        forged[..4].copy_from_slice(b"PTK2");
        assert!(chained_device_open(&c, &dev, &sk, &forged, &previous).is_err());
        assert!(device_open(&c, &dev, &sk, &e).is_err());
        // Bound to version, envelope id and recipient.
        let mut other = c.clone();
        other.amk_version = 3;
        assert!(chained_device_open(&other, &dev, &sk, &e, &previous).is_err());
        other = c.clone();
        other.envelope_id = [8; 16];
        assert!(chained_device_open(&other, &dev, &sk, &e, &previous).is_err());
        assert!(chained_device_open(&c, &[9; 16], &sk, &e, &previous).is_err());
        let mut v1 = c.clone();
        v1.amk_version = 1;
        assert!(fixture_chained_device_seal(&v1, &dev, &pk, &amk, &previous, &[7; 32]).is_err());
    }
}
