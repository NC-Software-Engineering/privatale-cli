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

//! JSON wire types of `docs/protocol/sync-v1.md`. Request types reject unknown
//! fields (a server must); response types ignore them (a client must).
use privatale_core::{
    operations::store::{Delivery, EncryptedItem, large_join, large_parts},
    sync_item_v1::{self, Context, Kind},
};
use serde::{Deserialize, Serialize};

pub const MAX_PUSH_ITEMS: usize = 32;
pub const MAX_PUSH_BYTES: usize = 4 << 20;
pub const MAX_PULL_ITEMS: u32 = 256;
pub const DEFAULT_PULL_ITEMS: u32 = 128;
pub const MAX_PULL_BYTES: usize = 8 << 20;
pub const MAX_CHUNK_BYTES: usize = 4 << 20;
/// Largest blob (the ciphertext of a 5 GB file, STO-12).
pub const MAX_BLOB_BYTES: u64 = 5_036_236_845;
/// Default media quota per owner (STO-12).
pub const DEFAULT_MEDIA_QUOTA: u64 = 20_000_000_000;
pub const MAX_SEQ: u64 = (1 << 53) - 1;
pub const FORMAT_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Uuid,
    Base64,
    Kind,
    Item,
}

pub fn uuid_string(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|v| format!("{v:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Exactly lowercase `8-4-4-4-12`; any other spelling is a different string.
pub fn parse_uuid(s: &str) -> Result<[u8; 16], WireError> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err(WireError::Uuid);
    }
    let mut out = [0; 16];
    let mut n = 0;
    let mut hi = None;
    for (i, &c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if c != b'-' {
                return Err(WireError::Uuid);
            }
            continue;
        }
        let v = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => return Err(WireError::Uuid),
        };
        match hi.take() {
            None => hi = Some(v),
            Some(h) => {
                out[n] = (h << 4) | v;
                n += 1;
            }
        }
    }
    Ok(out)
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict RFC 4648 §4: padded, no whitespace, canonical (zero unused bits).
pub fn b64_decode(s: &str) -> Result<Vec<u8>, WireError> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return Err(WireError::Base64);
    }
    let value = |c: u8| -> Result<u32, WireError> {
        Ok(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(WireError::Base64),
        } as u32)
    };
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (q, chunk) in b.chunks(4).enumerate() {
        let last = q + 1 == b.len() / 4;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err(WireError::Base64);
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            n = (n << 6) | value(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let keep = 3 - pad;
        if bytes[keep..].iter().any(|&x| x != 0) {
            return Err(WireError::Base64);
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Ok(out)
}

pub fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Change => "change",
        Kind::Snapshot => "snapshot",
        Kind::Epoch => "epoch",
        Kind::Purge => "purge",
        Kind::Embedding => "embedding",
    }
}

pub fn parse_kind(s: &str) -> Result<Kind, WireError> {
    Ok(match s {
        "change" => Kind::Change,
        "snapshot" => Kind::Snapshot,
        "epoch" => Kind::Epoch,
        "purge" => Kind::Purge,
        "embedding" => Kind::Embedding,
        _ => return Err(WireError::Kind),
    })
}

/// An item as pushed (request side).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Item {
    pub doc_id: String,
    pub item_id: String,
    pub kind: String,
    pub epoch: u64,
    pub key_version: u32,
    pub format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covers_up_to_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<String>,
    /// Push only, exactly for `epoch` items (§3): the cursor its device had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_seq: Option<u64>,
}

/// Validated item fields in their binary form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidItem {
    pub doc_id: [u8; 16],
    pub item_id: [u8; 16],
    pub kind: Kind,
    pub epoch: u64,
    pub key_version: u32,
    pub covers: Option<u64>,
    /// `baseSeq` of an `epoch` item (§3).
    pub base: Option<u64>,
    pub body: Body,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Inline(Vec<u8>),
    Blob([u8; 16]),
}

impl Body {
    pub fn size(&self) -> usize {
        match self {
            Body::Inline(p) => p.len(),
            Body::Blob(_) => 16,
        }
    }
}

impl Item {
    pub fn from_encrypted(e: &EncryptedItem) -> Self {
        let c = &e.context;
        Self {
            doc_id: uuid_string(&c.doc_id),
            item_id: uuid_string(&c.item_id),
            kind: kind_name(c.kind).into(),
            epoch: c.epoch,
            key_version: c.key_version,
            format_version: FORMAT_VERSION,
            covers_up_to_seq: c.covers_up_to_seq,
            payload: match large_parts(&e.ciphertext) {
                Some(_) => None,
                None => Some(b64_encode(&e.ciphertext)),
            },
            blob_ref: large_parts(&e.ciphertext).map(|(id, _)| uuid_string(&id)),
            base_seq: None,
        }
    }

    /// The push form of an `epoch` item: `base` is its device's cursor.
    pub fn with_base(mut self, base: Option<u64>) -> Self {
        self.base_seq = base;
        self
    }

    pub fn validate(&self) -> Result<ValidItem, WireError> {
        let kind = parse_kind(&self.kind)?;
        let body = match (&self.payload, &self.blob_ref) {
            (Some(p), None) => {
                let p = b64_decode(p)?;
                if p.len() > sync_item_v1::MAX_INLINE || !p.starts_with(b"PTI1") {
                    return Err(WireError::Item);
                }
                Body::Inline(p)
            }
            (None, Some(b)) => Body::Blob(parse_uuid(b)?),
            _ => return Err(WireError::Item),
        };
        if self.format_version != FORMAT_VERSION
            || self.key_version == 0
            || self.epoch > MAX_SEQ
            || (kind == Kind::Snapshot) != self.covers_up_to_seq.is_some()
            || self.covers_up_to_seq.is_some_and(|c| c > MAX_SEQ)
            // Only an `epoch` item may name a base; a push requires it (§3).
            || (self.base_seq.is_some() && kind != Kind::Epoch)
            || self.base_seq.is_some_and(|b| b > MAX_SEQ)
        {
            return Err(WireError::Item);
        }
        Ok(ValidItem {
            doc_id: parse_uuid(&self.doc_id)?,
            item_id: parse_uuid(&self.item_id)?,
            kind,
            epoch: self.epoch,
            key_version: self.key_version,
            covers: self.covers_up_to_seq,
            base: self.base_seq,
            body,
        })
    }
}

/// An item as returned by pull/checkpoint (response side; unknown fields ignored).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PulledItem {
    pub seq: u64,
    pub device_id: String,
    pub doc_id: String,
    pub item_id: String,
    pub kind: String,
    pub epoch: u64,
    pub key_version: u32,
    pub format_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covers_up_to_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_ref: Option<String>,
}

impl PulledItem {
    pub fn new(seq: u64, device: &[u8; 16], item: &Item) -> Self {
        Self {
            seq,
            device_id: uuid_string(device),
            doc_id: item.doc_id.clone(),
            item_id: item.item_id.clone(),
            kind: item.kind.clone(),
            epoch: item.epoch,
            key_version: item.key_version,
            format_version: item.format_version,
            covers_up_to_seq: item.covers_up_to_seq,
            payload: item.payload.clone(),
            blob_ref: item.blob_ref.clone(),
        }
    }

    pub fn item(&self) -> Item {
        Item {
            doc_id: self.doc_id.clone(),
            item_id: self.item_id.clone(),
            kind: self.kind.clone(),
            epoch: self.epoch,
            key_version: self.key_version,
            format_version: self.format_version,
            covers_up_to_seq: self.covers_up_to_seq,
            payload: self.payload.clone(),
            blob_ref: self.blob_ref.clone(),
            base_seq: None,
        }
    }

    /// Rebuild the AAD context with the client's own owner. The ciphertext is
    /// still unverified; the store opens it before applying anything.
    pub fn to_delivery(&self, owner: [u8; 16]) -> Result<Delivery, WireError> {
        if self.seq == 0 || self.seq > MAX_SEQ {
            return Err(WireError::Item);
        }
        let v = self.item().validate()?;
        // A blob-backed item arrives as a stub (`PTL1 || blobId`); the client
        // downloads the stream and rebuilds the local form before receiving it.
        let ciphertext = match v.body {
            Body::Inline(c) => c,
            Body::Blob(id) => large_join(id, &[]),
        };
        Ok(Delivery {
            seq: self.seq,
            item: EncryptedItem {
                context: Context {
                    owner_id: owner,
                    doc_id: v.doc_id,
                    item_id: v.item_id,
                    device_id: parse_uuid(&self.device_id)?,
                    key_version: v.key_version,
                    kind: v.kind,
                    epoch: v.epoch,
                    covers_up_to_seq: v.covers,
                },
                ciphertext,
            },
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PushRequest {
    pub device_id: String,
    pub items: Vec<Item>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PushResult {
    pub item_id: String,
    pub seq: Option<u64>,
    pub status: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PushResponse {
    pub results: Vec<PushResult>,
    pub head_seq: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PullResponse {
    pub items: Vec<PulledItem>,
    pub next_since: u64,
    pub head_seq: u64,
    pub more: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointResponse {
    pub covers: u64,
    pub snapshots: Vec<PulledItem>,
    pub purged: Vec<String>,
    pub head_seq: u64,
    /// Last `docId` of this page when more pages follow (§5.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_doc: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SnapshotRequest {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub create_only: bool,
    pub device_id: String,
    pub item: Item,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotResponse {
    pub item_id: String,
    pub seq: u64,
    pub status: String,
    pub head_seq: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AccountResponse {
    pub owner_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AckRequest {
    pub device_id: String,
    pub seq: u64,
}

/// `POST /keys/v1/held` (§6.2): the caller device durably holds every AMK
/// version up to `keyVersion`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeldRequest {
    pub device_id: String,
    pub key_version: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceRequest {
    pub device_id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfRevocation {
    pub key_version: u32,
    pub proof: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelfRevokeRequest {
    pub device_id: String,
    pub self_revocation: SelfRevocation,
}

// A malformed optional server receipt has no authority. Keep the device in
// the list so a revoked row without usable evidence can be reported.
fn listed_revocation<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<SelfRevocation>, D::Error> {
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).ok())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    /// A peer used the ordinary administrative revoke endpoint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub revoked_by_other: bool,
    #[serde(
        default,
        deserialize_with = "listed_revocation",
        skip_serializing_if = "Option::is_none"
    )]
    pub self_revocation: Option<SelfRevocation>,
    pub device_id: String,
    pub status: String,
    pub last_seen_at: String,
    pub stale: bool,
    /// Highest seq assigned to an item from this device (CONF-10).
    #[serde(default)]
    pub pushed_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_proof: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_key_version: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceKeyRequest {
    pub device_id: String,
    pub public_key: String,
    pub key_proof: String,
    pub proof_key_version: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlobStartRequest {
    pub device_id: String,
    pub blob_id: String,
    /// `item` (a large item's stream) or `media` (an attachment, §7).
    pub purpose: String,
    pub total_size: u64,
    pub chunk_count: u64,
    pub ciphertext_sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DevicesResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<String>,
    pub devices: Vec<DeviceInfo>,
}

/// An AMK envelope as stored and returned (response side; unknown fields
/// ignored, §1).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    pub envelope_id: String,
    pub key_version: u32,
    pub recipient_type: String,
    pub recipient_id: String,
    pub ciphertext: String,
}

/// An envelope in a `PUT` (request side; unknown fields rejected).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopeEntry {
    pub envelope_id: String,
    pub key_version: u32,
    pub recipient_type: String,
    pub recipient_id: String,
    pub ciphertext: String,
}

impl From<Envelope> for EnvelopeEntry {
    fn from(e: Envelope) -> Self {
        Self {
            envelope_id: e.envelope_id,
            key_version: e.key_version,
            recipient_type: e.recipient_type,
            recipient_id: e.recipient_id,
            ciphertext: e.ciphertext,
        }
    }
}

impl From<EnvelopeEntry> for Envelope {
    fn from(e: EnvelopeEntry) -> Self {
        Self {
            envelope_id: e.envelope_id,
            key_version: e.key_version,
            recipient_type: e.recipient_type,
            recipient_id: e.recipient_id,
            ciphertext: e.ciphertext,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvelopesRequest {
    pub device_id: String,
    pub envelopes: Vec<EnvelopeEntry>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EnvelopesResponse {
    pub envelopes: Vec<Envelope>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ErrorBody {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors_and_strictness() {
        for (raw, enc) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(raw.as_bytes()), enc);
            assert_eq!(b64_decode(enc).unwrap(), raw.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)).unwrap(), all);
        for bad in [
            "Zg", "Zg=", "Zh==", "Zm9=", "Z===", "Zg==Zg==", "Zm9v\n", "Zm-v", "Zm_v",
        ] {
            assert!(b64_decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn uuid_is_exactly_lowercase_hyphenated() {
        let id = [
            0x12, 0x3e, 0x45, 0x67, 0xe8, 0x9b, 0x42, 0xd3, 0xa4, 0x56, 0x42, 0x66, 0x14, 0x17,
            0x40, 0x00,
        ];
        let s = "123e4567-e89b-42d3-a456-426614174000";
        assert_eq!(uuid_string(&id), s);
        assert_eq!(parse_uuid(s).unwrap(), id);
        for bad in [
            "123E4567-e89b-42d3-a456-426614174000",
            "123e4567e89b42d3a456426614174000",
            "{123e4567-e89b-42d3-a456-426614174000}",
            "123e4567-e89b-42d3-a456-42661417400",
            "123e4567-e89b-42d3-a456_426614174000",
        ] {
            assert!(parse_uuid(bad).is_err(), "{bad}");
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormatRecord {
    pub key_version: u32,
    pub ciphertext: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FormatState {
    pub revision: u64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub record: Option<FormatRecord>,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FormatUpdate {
    pub expected_revision: u64,
    pub record: FormatRecord,
}
