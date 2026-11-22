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

//! In-memory reference server for `docs/protocol/sync-v1.md`. It is the
//! executable reading of the contract that the conformance scenarios run
//! against; it is not a production server and holds only synthetic test data.
use super::wire::*;
use privatale_core::sync_item_v1::Kind;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashMap};

pub const DAY: u64 = 86_400;
/// 2026-01-01T00:00:00Z; the reference clock only moves when a test says so.
const START: u64 = 1_767_225_600;
const INACTIVE: u64 = 90 * DAY;
const STALE: u64 = 180 * DAY;
pub const DEFAULT_QUOTA: u64 = 2_000_000_000;
const MAX_LISTED: usize = 1000;
const MAX_ENVELOPES: usize = 64;
/// Envelope limits per owner (§6, §8): stored count and the sum of the decoded
/// ciphertexts, after retiring envelopes no device can still use (§6.2).
pub const MAX_STORED_ENVELOPES: usize = 2000;
pub const MAX_STORED_ENVELOPE_BYTES: usize = 1_250_000;
pub const MAX_ENVELOPE_CIPHERTEXT: usize = 4096;
pub const MAX_CHECKPOINT_DOCS: usize = 256;
pub const MAX_QUOTA: u64 = 10_000_000_000;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq)]
struct Stored {
    item: Item,
    device: [u8; 16],
    doc: [u8; 16],
    kind: Kind,
    epoch: u64,
    size: u64,
    blob: Option<[u8; 16]>,
}

struct Blob {
    total: u64,
    count: u64,
    sha: [u8; 32],
    chunks: BTreeMap<u64, Vec<u8>>,
    committed: bool,
    started: u64,
    committed_at: u64,
    /// A media blob backs no item: once committed it stays until deleted (§7).
    media: bool,
    /// A deleted media blob stays as a tombstone (`410 blob_deleted`).
    deleted: bool,
}

/// Uploads not committed within a day expire (STO-09).
const UPLOAD_TTL: u64 = DAY;

fn chunk_len(total: u64, n: u64) -> u64 {
    (total - n * MAX_CHUNK_BYTES as u64).min(MAX_CHUNK_BYTES as u64)
}

#[derive(Default, Clone, Copy)]
struct Doc {
    epoch: u64,
    /// (coversUpToSeq, seq) of the latest snapshot in the current epoch.
    latest: Option<(u64, u64)>,
    purged: Option<u64>,
}

struct Device {
    session: u64,
    revoked: bool,
    ack: u64,
    last_seen: u64,
    /// (publicKey, keyProof, proofKeyVersion) as registered, opaque.
    key: Option<(String, String, u32)>,
    /// Highest seq assigned to an item from this device (CONF-10).
    pushed: u64,
    /// Inactive for 90 days: the next pull is `cursor_expired` (SYNC-08).
    expired: bool,
    /// Highest AMK version this device declared it durably holds
    /// (`POST /keys/v1/held`, never lowered, §6.2).
    held: u32,
}

struct Owner {
    next_seq: u64,
    live: BTreeMap<u64, Stored>,
    /// itemId -> (seq, content); kept after removal so a late retry stays a duplicate.
    ids: HashMap<[u8; 16], (u64, Stored)>,
    docs: HashMap<[u8; 16], Doc>,
    devices: BTreeMap<[u8; 16], Device>,
    envelopes: BTreeMap<String, Envelope>,
    used: u64,
    quota: u64,
    highest_removed: u64,
    blobs: HashMap<[u8; 16], Blob>,
    /// blobId -> the itemId that references it.
    blob_refs: HashMap<[u8; 16], [u8; 16]>,
    media_quota: u64,
}

impl Owner {
    fn new() -> Self {
        Self {
            next_seq: 1,
            live: BTreeMap::new(),
            ids: HashMap::new(),
            docs: HashMap::new(),
            devices: BTreeMap::new(),
            envelopes: BTreeMap::new(),
            used: 0,
            quota: DEFAULT_QUOTA,
            highest_removed: 0,
            blobs: HashMap::new(),
            blob_refs: HashMap::new(),
            media_quota: DEFAULT_MEDIA_QUOTA,
        }
    }

    /// Uncommitted uploads expire 24 h after their start, committed item
    /// blobs that no item references 24 h after their commit (§7). Committed
    /// media blobs and deleted tombstones stay.
    fn expire_uploads(&mut self, now: u64) {
        let refs = &self.blob_refs;
        self.blobs.retain(|id, b| {
            if b.deleted {
                true
            } else if b.committed {
                b.media || refs.contains_key(id) || now - b.committed_at < UPLOAD_TTL
            } else {
                now - b.started < UPLOAD_TTL
            }
        });
    }

    fn media_used(&self) -> u64 {
        self.blobs
            .values()
            .filter(|b| !b.deleted)
            .map(|b| b.total)
            .sum()
    }

    /// A `blobRef` is valid when it names a committed item blob that no
    /// other item references.
    fn blob_usable(&self, blob: [u8; 16], item: [u8; 16]) -> bool {
        self.blobs
            .get(&blob)
            .is_some_and(|b| b.committed && !b.media && !b.deleted)
            && self.blob_refs.get(&blob).is_none_or(|i| *i == item)
    }

    fn remove_where(&mut self, keep: impl Fn(u64, &Stored) -> bool) {
        let gone: Vec<u64> = self
            .live
            .iter()
            .filter(|(s, i)| !keep(**s, i))
            .map(|(s, _)| *s)
            .collect();
        for s in gone {
            let i = self.live.remove(&s).expect("listed");
            self.used -= i.size;
            self.highest_removed = self.highest_removed.max(s);
            if let Some(b) = i.blob {
                self.blobs.remove(&b);
                self.blob_refs.remove(&b);
            }
        }
    }

    fn is_checkpoint_item(&self, seq: u64, i: &Stored) -> bool {
        let d = self.docs.get(&i.doc).copied().unwrap_or_default();
        i.kind == Kind::Purge || (d.purged.is_none() && d.latest.is_some_and(|l| l.1 == seq))
    }

    fn covers(&self) -> u64 {
        let mut c = self.highest_removed;
        let lowest = self
            .live
            .iter()
            .find(|(s, i)| !self.is_checkpoint_item(**s, i))
            .map_or(self.next_seq, |(s, _)| *s);
        c = c.min(lowest - 1);
        for d in self.docs.values() {
            if let (None, Some(l)) = (d.purged, d.latest) {
                c = c.min(l.0);
            }
        }
        c
    }

    fn pulled(&self, seq: u64) -> PulledItem {
        let i = &self.live[&seq];
        PulledItem::new(seq, &i.device, &i.item)
    }
}

struct Session {
    owner: [u8; 16],
    id: u64,
    device: Option<[u8; 16]>,
    revoked: bool,
}

#[derive(Default)]
pub struct MemoryServer {
    owners: HashMap<[u8; 16], Owner>,
    sessions: HashMap<String, Session>,
    now: u64,
    next_session: u64,
    crash_once: bool,
}

type Fail = (u16, ErrorBody);

fn fail(status: u16, code: &str) -> Fail {
    (
        status,
        ErrorBody {
            error: code.into(),
            min_seq: None,
            used_bytes: None,
            quota_bytes: None,
        },
    )
}

fn json<T: Serialize>(status: u16, v: &T) -> Response {
    Response {
        status,
        body: serde_json::to_vec(v).expect("serializable"),
    }
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> Result<T, Fail> {
    serde_json::from_slice(body).map_err(|_| fail(400, "invalid_request"))
}

fn query(q: &str, allowed: &[&str]) -> Result<HashMap<String, String>, Fail> {
    let mut out = HashMap::new();
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or(fail(400, "invalid_request"))?;
        if !allowed.contains(&k) || out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(fail(400, "invalid_request"));
        }
    }
    Ok(out)
}

fn number(q: &HashMap<String, String>, k: &str, default: Option<u64>) -> Result<u64, Fail> {
    match q.get(k) {
        None => default.ok_or(fail(400, "invalid_request")),
        Some(v)
            if !v.is_empty()
                && v.len() < 17
                && v.bytes().all(|b| b.is_ascii_digit())
                && (v == "0" || !v.starts_with('0')) =>
        {
            let n: u64 = v.parse().map_err(|_| fail(400, "invalid_request"))?;
            if n > MAX_SEQ {
                Err(fail(400, "invalid_request"))
            } else {
                Ok(n)
            }
        }
        Some(_) => Err(fail(400, "invalid_request")),
    }
}

fn id(s: &str) -> Result<[u8; 16], Fail> {
    parse_uuid(s).map_err(|_| fail(400, "invalid_request"))
}

/// RFC 3339 UTC from Unix seconds (proleptic Gregorian, days-from-civil inverse).
pub fn rfc3339(t: u64) -> String {
    let (days, secs) = ((t / DAY) as i64, t % DAY);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

impl MemoryServer {
    pub fn new() -> Self {
        Self {
            now: START,
            next_session: 1,
            ..Self::default()
        }
    }

    // ---- Test harness hooks (not part of the wire contract). ----

    pub fn issue_session(&mut self, owner: [u8; 16], token: &str) {
        self.owners.entry(owner).or_insert_with(Owner::new);
        let id = self.next_session;
        self.next_session += 1;
        self.sessions.insert(
            token.into(),
            Session {
                owner,
                id,
                device: None,
                revoked: false,
            },
        );
    }

    pub fn revoke_session(&mut self, token: &str) {
        if let Some(s) = self.sessions.get_mut(token) {
            s.revoked = true;
        }
    }

    pub fn advance(&mut self, seconds: u64) {
        self.now += seconds;
    }

    /// Sizes of the owner's committed item blobs.
    pub fn committed_blobs(&self, owner: [u8; 16]) -> Vec<u64> {
        let mut v: Vec<u64> = self.owners.get(&owner).map_or(Vec::new(), |o| {
            o.blobs
                .values()
                .filter(|b| b.committed && !b.media && !b.deleted)
                .map(|b| b.total)
                .collect()
        });
        v.sort_unstable();
        v
    }

    /// Ids of the owner's media blobs that are committed and not deleted.
    pub fn media_blobs(&self, owner: [u8; 16]) -> Vec<[u8; 16]> {
        let mut v: Vec<[u8; 16]> = self.owners.get(&owner).map_or(Vec::new(), |o| {
            o.blobs
                .iter()
                .filter(|(_, b)| b.committed && b.media && !b.deleted)
                .map(|(id, _)| *id)
                .collect()
        });
        v.sort_unstable();
        v
    }

    /// Flip one byte of a stored blob chunk (tests: a server that corrupts).
    pub fn corrupt_blob(&mut self, owner: [u8; 16], blob: [u8; 16], offset: usize) -> bool {
        let Some(b) = self
            .owners
            .get_mut(&owner)
            .and_then(|o| o.blobs.get_mut(&blob))
        else {
            return false;
        };
        let n = (offset / MAX_CHUNK_BYTES) as u64;
        match b.chunks.get_mut(&n) {
            Some(c) if offset % MAX_CHUNK_BYTES < c.len() => {
                c[offset % MAX_CHUNK_BYTES] ^= 1;
                true
            }
            _ => false,
        }
    }

    pub fn set_media_quota(&mut self, owner: [u8; 16], bytes: u64) {
        self.owners
            .entry(owner)
            .or_insert_with(Owner::new)
            .media_quota = bytes;
    }

    pub fn set_quota(&mut self, owner: [u8; 16], bytes: u64) -> bool {
        if bytes > MAX_QUOTA {
            return false;
        }
        self.owners.entry(owner).or_insert_with(Owner::new).quota = bytes;
        true
    }

    /// Exercise a refusal after an unanswered write without changing device progress.
    #[cfg(test)]
    pub(crate) fn drop_retired_receipt(&mut self, owner: [u8; 16], item: [u8; 16]) {
        let o = self.owners.get_mut(&owner).unwrap();
        let (seq, _) = o.ids.remove(&item).unwrap();
        assert!(!o.live.contains_key(&seq));
    }

    /// Store a snapshot but skip its compaction, as if the server crashed
    /// between the write and the deletion (SYNC-07).
    pub fn crash_after_next_snapshot_write(&mut self) {
        self.crash_once = true;
    }

    // ---- Wire entry point. ----

    pub fn handle(
        &mut self,
        method: &str,
        target: &str,
        bearer: Option<&str>,
        body: &[u8],
    ) -> Response {
        match self.route(method, target, bearer, body) {
            Ok(r) => r,
            Err((status, e)) => json(status, &e),
        }
    }

    fn route(
        &mut self,
        method: &str,
        target: &str,
        bearer: Option<&str>,
        body: &[u8],
    ) -> Result<Response, Fail> {
        let (path, q) = target.split_once('?').unwrap_or((target, ""));
        let token = bearer.ok_or(fail(401, "unauthenticated"))?;
        let session = self
            .sessions
            .get(token)
            .filter(|s| !s.revoked)
            .ok_or(fail(401, "unauthenticated"))?;
        let (owner, sid) = (session.owner, session.id);
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method, segments.as_slice()) {
            ("POST", ["sync", "v1", "push"]) => {
                let r: PushRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                self.push(owner, device, r.items)
            }
            ("GET", ["sync", "v1", "pull"]) => {
                let q = query(q, &["deviceId", "since", "limit"])?;
                let (device, _) = self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let since = number(&q, "since", None)?;
                let limit = number(&q, "limit", Some(u64::from(DEFAULT_PULL_ITEMS)))?;
                if limit == 0 || limit > u64::from(MAX_PULL_ITEMS) {
                    return Err(fail(400, "invalid_request"));
                }
                // SYNC-08: whichever request noticed the pause, this pull is
                // the one that reports it (once).
                let expired = std::mem::take(
                    &mut self
                        .owners
                        .get_mut(&owner)
                        .expect("owner")
                        .devices
                        .get_mut(&device)
                        .expect("admitted")
                        .expired,
                );
                self.pull(owner, since, limit as usize, expired)
            }
            ("GET", ["sync", "v1", "checkpoint"]) => {
                let q = query(q, &["deviceId", "afterDoc"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let after = q.get("afterDoc").map(|a| id(a)).transpose()?;
                Ok(self.checkpoint(owner, after))
            }
            ("GET", ["sync", "v1", "account"]) => {
                let q = query(q, &["deviceId"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                Ok(json(
                    200,
                    &AccountResponse {
                        owner_id: uuid_string(&owner),
                    },
                ))
            }
            ("POST", ["sync", "v1", "snapshot"]) => {
                let r: SnapshotRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                self.snapshot(owner, device, r.item)
            }
            ("POST", ["sync", "v1", "ack"]) => {
                let r: AckRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                let o = self.owners.get_mut(&owner).expect("owner");
                if r.seq >= o.next_seq {
                    return Err(fail(400, "invalid_request"));
                }
                let d = o.devices.get_mut(&device).expect("admitted");
                d.ack = d.ack.max(r.seq);
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("GET", ["devices", "v1"]) => {
                let q = query(q, &["deviceId"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let now = self.now;
                let o = &self.owners[&owner];
                let devices = o
                    .devices
                    .iter()
                    .take(MAX_LISTED)
                    .map(|(id, d)| DeviceInfo {
                        device_id: uuid_string(id),
                        status: if d.revoked { "revoked" } else { "active" }.into(),
                        last_seen_at: rfc3339(d.last_seen),
                        stale: now - d.last_seen >= STALE,
                        pushed_seq: d.pushed,
                        public_key: d.key.as_ref().map(|k| k.0.clone()),
                        key_proof: d.key.as_ref().map(|k| k.1.clone()),
                        proof_key_version: d.key.as_ref().map(|k| k.2),
                    })
                    .collect();
                Ok(json(200, &DevicesResponse { devices }))
            }
            ("POST", ["devices", "v1", target, "revoke"]) => {
                let target = id(target)?;
                let r: DeviceRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                if target == device {
                    return Err(fail(400, "invalid_request"));
                }
                let d = self
                    .owners
                    .get_mut(&owner)
                    .expect("owner")
                    .devices
                    .get_mut(&target)
                    .ok_or(fail(404, "not_found"))?;
                d.revoked = true;
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("PUT", ["devices", "v1", "key"]) => {
                let r: DeviceKeyRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                let pk = b64_decode(&r.public_key).map_err(|_| fail(400, "invalid_request"))?;
                let proof = b64_decode(&r.key_proof).map_err(|_| fail(400, "invalid_request"))?;
                if pk.len() != 32 || proof.len() != 32 || r.proof_key_version == 0 {
                    return Err(fail(400, "invalid_request"));
                }
                let d = self
                    .owners
                    .get_mut(&owner)
                    .expect("owner")
                    .devices
                    .get_mut(&device)
                    .expect("admitted");
                let key = (r.public_key, r.key_proof, r.proof_key_version);
                match &d.key {
                    Some(k) if *k != key => return Err(fail(409, "device_key_conflict")),
                    _ => d.key = Some(key),
                }
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("POST", ["blobs", "v1"]) => {
                let r: BlobStartRequest = parse(body)?;
                self.admit(token, owner, sid, &r.device_id)?;
                let blob = id(&r.blob_id)?;
                let media = match r.purpose.as_str() {
                    "item" => false,
                    "media" => true,
                    _ => return Err(fail(400, "invalid_request")),
                };
                let sha: [u8; 32] = b64_decode(&r.ciphertext_sha256)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .ok_or(fail(400, "invalid_request"))?;
                if r.total_size > MAX_BLOB_BYTES {
                    return Err(fail(413, "blob_too_large"));
                }
                if r.total_size == 0
                    || r.chunk_count != r.total_size.div_ceil(MAX_CHUNK_BYTES as u64)
                {
                    return Err(fail(400, "invalid_request"));
                }
                let now = self.now;
                let o = self.owners.get_mut(&owner).expect("owner");
                o.expire_uploads(now);
                if let Some(b) = o.blobs.get(&blob) {
                    if b.deleted {
                        return Err(fail(410, "blob_deleted"));
                    }
                    return if (b.total, b.count, b.sha, b.media)
                        == (r.total_size, r.chunk_count, sha, media)
                    {
                        Ok(Response {
                            status: 204,
                            body: vec![],
                        })
                    } else {
                        Err(fail(409, "blob_conflict"))
                    };
                }
                if o.media_used() + r.total_size > o.media_quota {
                    return Err((
                        507,
                        ErrorBody {
                            error: "quota_exceeded".into(),
                            min_seq: None,
                            used_bytes: Some(o.media_used()),
                            quota_bytes: Some(o.media_quota),
                        },
                    ));
                }
                o.blobs.insert(
                    blob,
                    Blob {
                        total: r.total_size,
                        count: r.chunk_count,
                        sha,
                        chunks: BTreeMap::new(),
                        committed: false,
                        started: now,
                        committed_at: 0,
                        media,
                        deleted: false,
                    },
                );
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("PUT", ["blobs", "v1", blob, "chunks", n]) => {
                let q = query(q, &["deviceId"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let n = number(&HashMap::from([("n".into(), n.to_string())]), "n", None)?;
                let now = self.now;
                let o = self.owners.get_mut(&owner).expect("owner");
                o.expire_uploads(now);
                let b = o.blobs.get_mut(&blob).ok_or(fail(404, "not_found"))?;
                if b.deleted {
                    return Err(fail(410, "blob_deleted"));
                }
                if n >= b.count || body.len() as u64 != chunk_len(b.total, n) {
                    return Err(fail(400, "invalid_request"));
                }
                if b.committed && b.chunks.get(&n).map(Vec::as_slice) != Some(body) {
                    return Err(fail(409, "blob_committed"));
                }
                b.chunks.insert(n, body.to_vec());
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("POST", ["blobs", "v1", blob, "commit"]) => {
                let r: DeviceRequest = parse(body)?;
                self.admit(token, owner, sid, &r.device_id)?;
                let blob = id(blob)?;
                let now = self.now;
                let o = self.owners.get_mut(&owner).expect("owner");
                o.expire_uploads(now);
                let b = o.blobs.get_mut(&blob).ok_or(fail(404, "not_found"))?;
                if b.deleted {
                    return Err(fail(410, "blob_deleted"));
                }
                if !b.committed {
                    let complete = (0..b.count).all(|n| b.chunks.contains_key(&n));
                    let all: Vec<u8> = b.chunks.values().flatten().copied().collect();
                    if !complete || privatale_core::sha256(&all) != b.sha {
                        return Err(fail(409, "blob_mismatch"));
                    }
                    b.committed = true;
                    b.committed_at = now;
                }
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("GET", ["blobs", "v1", blob, "chunks", n]) => {
                let q = query(q, &["deviceId"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let n = number(&HashMap::from([("n".into(), n.to_string())]), "n", None)?;
                let now = self.now;
                let o = self.owners.get_mut(&owner).expect("owner");
                o.expire_uploads(now);
                let b = o.blobs.get(&blob).ok_or(fail(404, "not_found"))?;
                if b.deleted {
                    return Err(fail(410, "blob_deleted"));
                }
                if !b.committed {
                    return Err(fail(404, "not_found"));
                }
                let chunk = b.chunks.get(&n).ok_or(fail(404, "not_found"))?;
                Ok(Response {
                    status: 200,
                    body: chunk.clone(),
                })
            }
            ("DELETE", ["blobs", "v1", blob]) => {
                let q = query(q, &["deviceId"])?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let now = self.now;
                let o = self.owners.get_mut(&owner).expect("owner");
                o.expire_uploads(now);
                // Item blobs go only with their item (§7).
                let b = o
                    .blobs
                    .get_mut(&blob)
                    .filter(|b| b.media)
                    .ok_or(fail(404, "not_found"))?;
                b.deleted = true;
                b.chunks.clear();
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("PUT", ["keys", "v1", "envelopes"]) => {
                let r: EnvelopesRequest = parse(body)?;
                self.admit(token, owner, sid, &r.device_id)?;
                if r.envelopes.is_empty() {
                    return Err(fail(400, "invalid_request"));
                }
                if r.envelopes.len() > MAX_ENVELOPES {
                    return Err(fail(413, "batch_too_large"));
                }
                let mut ids = std::collections::HashSet::new();
                for e in &r.envelopes {
                    id(&e.envelope_id)?;
                    id(&e.recipient_id)?;
                    let bytes =
                        b64_decode(&e.ciphertext).map_err(|_| fail(400, "invalid_request"))?;
                    if e.key_version == 0
                        || !matches!(e.recipient_type.as_str(), "device" | "recovery")
                        || bytes.len() > MAX_ENVELOPE_CIPHERTEXT
                        || !ids.insert(e.envelope_id.clone())
                    {
                        return Err(fail(400, "invalid_request"));
                    }
                }
                let o = self.owners.get_mut(&owner).expect("owner");
                // §6.2: an envelope no device can still use is retired; it is
                // as if absent (its id is forgotten) from here on. A device
                // envelope is kept only for an active device of the owner.
                let retired = |e: &Envelope| {
                    e.recipient_type == "device"
                        && id(&e.recipient_id)
                            .ok()
                            .and_then(|d| o.devices.get(&d))
                            .is_none_or(|d| d.revoked || e.key_version <= d.held)
                };
                let live: BTreeMap<String, Envelope> = o
                    .envelopes
                    .iter()
                    .filter(|(_, e)| !retired(e))
                    .map(|(k, e)| (k.clone(), e.clone()))
                    .collect();
                let mut missing = Vec::new();
                for e in r.envelopes {
                    let e = Envelope::from(e);
                    match live.get(&e.envelope_id) {
                        Some(x) if *x == e => {}
                        Some(_) => return Err(fail(409, "envelope_conflict")),
                        None => missing.push(e),
                    }
                }
                if missing.is_empty() {
                    return Ok(Response {
                        status: 204,
                        body: vec![],
                    });
                }
                let mut next = live;
                for e in missing.into_iter().filter(|e| !retired(e)) {
                    next.insert(e.envelope_id.clone(), e);
                }
                let bytes: usize = next
                    .values()
                    .map(|e| b64_decode(&e.ciphertext).map_or(0, |b| b.len()))
                    .sum();
                if next.len() > MAX_STORED_ENVELOPES || bytes > MAX_STORED_ENVELOPE_BYTES {
                    return Err(fail(413, "envelope_limit"));
                }
                o.envelopes = next;
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("POST", ["keys", "v1", "held"]) => {
                let r: HeldRequest = parse(body)?;
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                if r.key_version == 0 {
                    return Err(fail(400, "invalid_request"));
                }
                let o = self.owners.get_mut(&owner).expect("owner");
                let d = o.devices.get_mut(&device).expect("admitted");
                d.held = d.held.max(r.key_version);
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("GET", ["keys", "v1", "envelopes"]) => {
                let q = query(q, &["deviceId", "minKeyVersion"])?;
                let raw = q
                    .get("deviceId")
                    .ok_or(fail(400, "invalid_request"))?
                    .clone();
                let (device, _) = self.admit(token, owner, sid, &raw)?;
                let min = number(&q, "minKeyVersion", Some(1))?;
                let o = &self.owners[&owner];
                // §6.2: the caller's envelopes up to its declared version are
                // retired, cleaned up or not, and never listed.
                let held = o.devices[&device].held;
                let mut envelopes: Vec<Envelope> = o
                    .envelopes
                    .values()
                    .filter(|e| u64::from(e.key_version) >= min)
                    .filter(|e| {
                        e.recipient_type == "recovery"
                            || (e.recipient_id == raw && e.key_version > held)
                    })
                    .cloned()
                    .collect();
                envelopes.sort_by(|a, b| {
                    (a.key_version, &a.envelope_id).cmp(&(b.key_version, &b.envelope_id))
                });
                envelopes.truncate(MAX_LISTED);
                Ok(json(200, &EnvelopesResponse { envelopes }))
            }
            _ => Err(fail(404, "not_found")),
        }
    }

    /// Returns the device and whether it had been idle for 90 days before this call.
    fn admit(
        &mut self,
        token: &str,
        owner: [u8; 16],
        sid: u64,
        raw: &str,
    ) -> Result<([u8; 16], bool), Fail> {
        let device = id(raw)?;
        let session = self.sessions.get_mut(token).expect("authenticated");
        if session.device.is_some_and(|d| d != device) {
            return Err(fail(403, "device_mismatch"));
        }
        let now = self.now;
        let o = self.owners.get_mut(&owner).expect("owner");
        let idle = match o.devices.get_mut(&device) {
            Some(d) if d.session != sid => return Err(fail(403, "device_mismatch")),
            Some(d) if d.revoked => return Err(fail(403, "device_revoked")),
            Some(d) => {
                let idle = now - d.last_seen >= INACTIVE;
                d.last_seen = now;
                d.expired |= idle;
                idle
            }
            None => {
                o.devices.insert(
                    device,
                    Device {
                        session: sid,
                        revoked: false,
                        ack: 0,
                        last_seen: now,
                        key: None,
                        pushed: 0,
                        expired: false,
                        held: 0,
                    },
                );
                false
            }
        };
        session.device = Some(device);
        Ok((device, idle))
    }

    fn push(
        &mut self,
        owner: [u8; 16],
        device: [u8; 16],
        items: Vec<Item>,
    ) -> Result<Response, Fail> {
        if items.is_empty() {
            return Err(fail(400, "invalid_request"));
        }
        if items.len() > MAX_PUSH_ITEMS {
            return Err(fail(413, "batch_too_large"));
        }
        let valid: Vec<ValidItem> = items
            .iter()
            .map(|i| i.validate().map_err(|_| fail(400, "invalid_request")))
            .collect::<Result<_, _>>()?;
        if valid.iter().map(|v| v.body.size()).sum::<usize>() > MAX_PUSH_BYTES {
            return Err(fail(413, "batch_too_large"));
        }
        // A push carries no snapshot, and exactly its `epoch` items name a
        // base (§3, §5.1).
        if valid
            .iter()
            .any(|v| v.kind == Kind::Snapshot || (v.kind == Kind::Epoch) != v.base.is_some())
        {
            return Err(fail(400, "invalid_request"));
        }
        let now = self.now;
        let o = self.owners.get_mut(&owner).expect("owner");
        if valid
            .iter()
            .any(|v| v.base.is_some_and(|b| b >= o.next_seq))
        {
            return Err(fail(400, "invalid_request"));
        }
        o.expire_uploads(now);
        let new_bytes: u64 = valid
            .iter()
            .filter(|v| !o.ids.contains_key(&v.item_id))
            .map(|v| v.body.size() as u64)
            .sum();
        if o.used + new_bytes > o.quota {
            return Err((
                507,
                ErrorBody {
                    error: "quota_exceeded".into(),
                    min_seq: None,
                    used_bytes: Some(o.used),
                    quota_bytes: Some(o.quota),
                },
            ));
        }
        let mut results = Vec::new();
        let mut stopped = false;
        for (mut item, v) in items.into_iter().zip(valid) {
            // `baseSeq` is a request parameter, not part of the stored item.
            item.base_seq = None;
            let item_id = item.item_id.clone();
            let mut result = |seq: Option<u64>, status: &str| {
                results.push(PushResult {
                    item_id: item_id.clone(),
                    seq,
                    status: status.into(),
                })
            };
            if stopped {
                result(None, "rejected:not_processed");
                continue;
            }
            let blob = match v.body {
                Body::Blob(b) => Some(b),
                Body::Inline(_) => None,
            };
            let stored = Stored {
                size: v.body.size() as u64,
                item,
                device,
                doc: v.doc_id,
                kind: v.kind,
                epoch: v.epoch,
                blob,
            };
            if let Some((seq, old)) = o.ids.get(&v.item_id) {
                if *old == stored {
                    result(Some(*seq), "duplicate");
                } else {
                    result(None, "rejected:item_conflict");
                    stopped = true;
                }
                continue;
            }
            if blob.is_some_and(|b| !o.blob_usable(b, v.item_id)) {
                result(None, "rejected:blob_missing");
                stopped = true;
                continue;
            }
            let doc = o.docs.get(&v.doc_id).copied();
            // CONF-08: an epoch deletes the old history, so its device must
            // have seen every retained item of the document.
            let unseen = |o: &Owner| {
                v.base
                    .is_some_and(|base| o.live.range(base + 1..).any(|(_, i)| i.doc == v.doc_id))
            };
            let rejection = match doc {
                Some(d) if d.purged.is_some() => Some("rejected:doc_purged"),
                // A purge applies to the document in whatever epoch it is.
                Some(_) if v.kind == Kind::Purge => None,
                Some(d) if v.kind == Kind::Epoch && v.epoch <= d.epoch => {
                    Some("rejected:stale_epoch")
                }
                Some(_) if v.kind == Kind::Epoch && unseen(o) => Some("rejected:stale_base"),
                Some(d) if v.kind != Kind::Epoch && v.epoch < d.epoch => {
                    Some("rejected:stale_epoch")
                }
                Some(d) if v.kind != Kind::Epoch && v.epoch > d.epoch => {
                    Some("rejected:epoch_ahead")
                }
                _ => None,
            };
            if let Some(r) = rejection {
                result(None, r);
                stopped = true;
                continue;
            }
            let seq = o.next_seq;
            o.next_seq += 1;
            o.used += stored.size;
            if let Some(b) = blob {
                o.blob_refs.insert(b, v.item_id);
            }
            o.ids.insert(v.item_id, (seq, stored.clone()));
            o.live.insert(seq, stored);
            o.devices.get_mut(&device).expect("admitted").pushed = seq;
            let d = o.docs.entry(v.doc_id).or_insert(Doc {
                epoch: v.epoch,
                latest: None,
                purged: None,
            });
            match v.kind {
                Kind::Epoch => {
                    d.epoch = v.epoch;
                    d.latest = None;
                    let (doc, epoch) = (v.doc_id, v.epoch);
                    o.remove_where(|_, i| i.doc != doc || i.epoch >= epoch);
                }
                Kind::Purge => {
                    d.purged = Some(seq);
                    d.latest = None;
                    let doc = v.doc_id;
                    o.remove_where(|s, i| i.doc != doc || s == seq);
                }
                _ => {}
            }
            result(Some(seq), "stored");
        }
        Ok(json(
            200,
            &PushResponse {
                results,
                head_seq: o.next_seq,
            },
        ))
    }

    fn pull(
        &mut self,
        owner: [u8; 16],
        since: u64,
        limit: usize,
        idle: bool,
    ) -> Result<Response, Fail> {
        let o = &self.owners[&owner];
        if since >= o.next_seq {
            return Err(fail(409, "cursor_ahead"));
        }
        let covers = o.covers();
        if idle || since < covers {
            return Err((
                410,
                ErrorBody {
                    error: "cursor_expired".into(),
                    min_seq: Some(covers),
                    used_bytes: None,
                    quota_bytes: None,
                },
            ));
        }
        let mut items = Vec::new();
        let mut bytes = 0usize;
        let mut more = false;
        for (seq, i) in o.live.range(since + 1..o.next_seq) {
            if items.len() == limit
                || (!items.is_empty() && bytes + i.size as usize > MAX_PULL_BYTES)
            {
                more = true;
                break;
            }
            bytes += i.size as usize;
            items.push(o.pulled(*seq));
        }
        let next_since = if more {
            items.last().map_or(since, |i: &PulledItem| i.seq)
        } else {
            since.max(o.next_seq - 1)
        };
        Ok(json(
            200,
            &PullResponse {
                items,
                next_since,
                head_seq: o.next_seq,
                more,
            },
        ))
    }

    /// One page of the checkpoint (§5.3): documents above `after` in `docId`
    /// order, at most 256 of them and 8 MiB of snapshot payload.
    fn checkpoint(&self, owner: [u8; 16], after: Option<[u8; 16]>) -> Response {
        let o = &self.owners[&owner];
        let mut docs: Vec<([u8; 16], Doc)> = o
            .docs
            .iter()
            .filter(|(id, d)| {
                after.is_none_or(|a| **id > a) && (d.purged.is_some() || d.latest.is_some())
            })
            .map(|(id, d)| (*id, *d))
            .collect();
        docs.sort_by_key(|(id, _)| *id);
        let (mut snapshots, mut purged, mut bytes, mut next_doc) =
            (Vec::new(), Vec::new(), 0, None);
        for (n, (id, d)) in docs.iter().enumerate() {
            let size = match (d.purged, d.latest) {
                (None, Some(l)) => o.live[&l.1].size as usize,
                _ => 0,
            };
            if n == MAX_CHECKPOINT_DOCS || (n > 0 && bytes + size > MAX_PULL_BYTES) {
                next_doc = Some(uuid_string(&docs[n - 1].0));
                break;
            }
            bytes += size;
            match (d.purged, d.latest) {
                (Some(_), _) => purged.push(uuid_string(id)),
                (None, Some(l)) => snapshots.push(o.pulled(l.1)),
                (None, None) => {}
            }
        }
        json(
            200,
            &CheckpointResponse {
                covers: o.covers(),
                snapshots,
                purged,
                head_seq: o.next_seq,
                next_doc,
            },
        )
    }

    fn snapshot(
        &mut self,
        owner: [u8; 16],
        device: [u8; 16],
        item: Item,
    ) -> Result<Response, Fail> {
        let v = item.validate().map_err(|_| fail(400, "invalid_request"))?;
        if v.kind != Kind::Snapshot {
            return Err(fail(400, "invalid_request"));
        }
        let crash = std::mem::take(&mut self.crash_once);
        let now = self.now;
        let o = self.owners.get_mut(&owner).expect("owner");
        o.expire_uploads(now);
        let covers = v.covers.expect("validated snapshot");
        let blob = match v.body {
            Body::Blob(b) => Some(b),
            Body::Inline(_) => None,
        };
        let stored = Stored {
            size: v.body.size() as u64,
            item: item.clone(),
            device,
            doc: v.doc_id,
            kind: v.kind,
            epoch: v.epoch,
            blob,
        };
        let respond = |seq: u64, status: &str, head: u64| {
            json(
                200,
                &SnapshotResponse {
                    item_id: item.item_id.clone(),
                    seq,
                    status: status.into(),
                    head_seq: head,
                },
            )
        };
        if let Some((seq, old)) = o.ids.get(&v.item_id) {
            return if *old == stored {
                Ok(respond(*seq, "duplicate", o.next_seq))
            } else {
                Err(fail(409, "item_conflict"))
            };
        }
        let d = o
            .docs
            .get(&v.doc_id)
            .copied()
            .ok_or(fail(400, "invalid_request"))?;
        if d.purged.is_some() {
            return Err(fail(409, "doc_purged"));
        }
        if v.epoch != d.epoch {
            return Err(fail(409, "stale_epoch"));
        }
        if covers >= o.next_seq {
            return Err(fail(400, "invalid_request"));
        }
        if blob.is_some_and(|b| !o.blob_usable(b, v.item_id)) {
            return Err(fail(409, "blob_missing"));
        }
        if o.used + stored.size > o.quota {
            return Err((
                507,
                ErrorBody {
                    error: "quota_exceeded".into(),
                    min_seq: None,
                    used_bytes: Some(o.used),
                    quota_bytes: Some(o.quota),
                },
            ));
        }
        let seq = o.next_seq;
        o.next_seq += 1;
        o.used += stored.size;
        if let Some(b) = blob {
            o.blob_refs.insert(b, v.item_id);
        }
        o.ids.insert(v.item_id, (seq, stored.clone()));
        o.live.insert(seq, stored);
        o.devices.get_mut(&device).expect("admitted").pushed = seq;
        let doc = o.docs.get_mut(&v.doc_id).expect("checked");
        if doc.latest.is_none_or(|l| covers > l.0) {
            doc.latest = Some((covers, seq));
        }
        if !crash {
            Self::compact(o, v.doc_id);
        }
        Ok(respond(seq, "stored", o.next_seq))
    }

    /// Idempotent: delete what the latest snapshot covers. Re-run on any later
    /// snapshot of the document, so a skipped run loses nothing (SYNC-07).
    fn compact(o: &mut Owner, doc: [u8; 16]) {
        let d = o.docs[&doc];
        if let Some((covers, latest)) = d.latest {
            o.remove_where(|s, i| {
                i.doc != doc
                    || s == latest
                    || s > covers
                    || matches!(i.kind, Kind::Purge | Kind::Embedding)
                    || i.epoch > d.epoch
            });
        }
    }
}
