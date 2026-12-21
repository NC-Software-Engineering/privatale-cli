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
mod takeover;
use privatale_core::sync_item_v1::Kind;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::{BTreeMap, HashMap};
pub use takeover::REFERENCE_ORIGIN;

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
    initial: bool,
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
    self_revocation: Option<SelfRevocation>,
    revoked_by_other: bool,
    session: u64,
    revoked: bool,
    last_seen: u64,
    /// (publicKey, keyProof, proofKeyVersion) as registered, opaque.
    key: Option<(String, String, u32)>,
    /// Highest AMK version this device declared it durably holds
    /// (`POST /keys/v1/held`, never lowered, §6.2).
    held: u32,
}

struct Owner {
    format: FormatState,
    main: Stream,
    modules: BTreeMap<[u8; 16], Stream>,
    devices: BTreeMap<[u8; 16], Device>,
    envelopes: BTreeMap<String, Envelope>,
    quota: u64,
    media_quota: u64,
}
impl Owner {
    fn has_vault_data(&self) -> bool {
        self.format.record.is_some()
            || !self.envelopes.is_empty()
            || self.devices.values().any(|device| device.key.is_some())
            || std::iter::once(&self.main)
                .chain(self.modules.values())
                .any(|stream| stream.next_seq > 1 || !stream.blobs.is_empty())
    }

    fn module_slots_full_for(&self, id: &[u8; 16]) -> bool {
        let occupies = |s: &Stream| s.next_seq > 1 || s.blobs.values().any(|b| !b.deleted);
        !self.modules.get(id).is_some_and(occupies)
            && self
                .modules
                .values()
                .filter(|s| occupies(s))
                .take(31)
                .count()
                == 31
    }

    fn new() -> Self {
        Self {
            format: FormatState::default(),
            main: Stream::new(),
            modules: Default::default(),
            devices: Default::default(),
            envelopes: Default::default(),
            quota: DEFAULT_QUOTA,
            media_quota: DEFAULT_MEDIA_QUOTA,
        }
    }
    fn expire_staging(&mut self, now: u64) {
        self.main.expire_uploads(now);
        for s in self.modules.values_mut() {
            s.expire_uploads(now)
        }
        self.modules
            .retain(|_, s| s.next_seq > 1 || !s.blobs.is_empty());
    }
    fn used_total(&self) -> u64 {
        self.main.used + self.modules.values().map(|s| s.used).sum::<u64>()
    }
    fn media_total(&self) -> u64 {
        self.main.media_used() + self.modules.values().map(Stream::media_used).sum::<u64>()
    }
}
#[derive(Default)]
struct Progress {
    pushed: u64,
    ack: u64,
    last_seen: Option<u64>,
    expired: bool,
}
impl Progress {
    fn touch(&mut self, now: u64) {
        if let Some(last) = self.last_seen.replace(now) {
            self.expired |= now - last >= INACTIVE;
        }
    }
}
struct Stream {
    progress: HashMap<[u8; 16], Progress>,
    next_seq: u64,
    live: BTreeMap<u64, Stored>,
    /// itemId -> (seq, content); kept after removal so a late retry stays a duplicate.
    ids: HashMap<[u8; 16], (u64, Stored)>,
    docs: HashMap<[u8; 16], Doc>,
    used: u64,
    highest_removed: u64,
    blobs: HashMap<[u8; 16], Blob>,
    /// blobId -> the itemId that references it.
    blob_refs: HashMap<[u8; 16], [u8; 16]>,
}

impl Stream {
    fn new() -> Self {
        Self {
            next_seq: 1,
            live: BTreeMap::new(),
            ids: HashMap::new(),
            docs: HashMap::new(),
            progress: HashMap::new(),
            used: 0,
            highest_removed: 0,
            blobs: HashMap::new(),
            blob_refs: HashMap::new(),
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
    takeover: takeover::State,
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
            o.main
                .blobs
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
            o.main
                .blobs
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
            .and_then(|o| o.main.blobs.get_mut(&blob))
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
        let (seq, _) = o.main.ids.remove(&item).unwrap();
        assert!(!o.main.live.contains_key(&seq));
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
        if session
            .device
            .and_then(|id| self.owners.get(&owner)?.devices.get(&id))
            .is_some_and(|d| d.self_revocation.is_some())
        {
            return Err(fail(403, "device_revoked"));
        }
        if path.starts_with("/devices/v1/takeover/")
            || matches!(path, "/devices/v1/session" | "/devices/v1/binding")
        {
            return self.takeover_request(method, path, q, token, body);
        }
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        if method == "GET" && segments == ["keys", "v1", "enrollment"] {
            query(q, &[])?;
            let o = self.owners.get(&owner).expect("session owner");
            let mut roots = o
                .envelopes
                .values()
                .filter(|e| e.key_version == 1 && e.recipient_type == "recovery");
            let root = roots.next();
            if roots.next().is_some() || root.is_none() && o.has_vault_data() {
                return Err(fail(409, "vault_conflict"));
            }
            return Ok(json(
                200,
                &serde_json::json!({"ownerId":uuid_string(&owner),"root":root}),
            ));
        }
        if let ["sync", "v2", "streams"] = segments.as_slice()
            && method == "GET"
        {
            let q = query(q, &["deviceId"])?;
            let (device, _) = self.admit(
                token,
                owner,
                sid,
                q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
            )?;
            let o = self.owners.get_mut(&owner).unwrap();
            o.expire_staging(self.now);
            let rows=std::iter::once((&owner,&o.main)).chain(o.modules.iter().filter(|(_,s)|s.next_seq>1 || s.blobs.values().any(|b|!b.deleted && b.media && b.committed))).map(|(id,s)|serde_json::json!({"streamId":uuid_string(id),"headSeq":s.next_seq,"pushedSeq":s.progress.get(&device).map_or(0,|x|x.pushed),"usedBytes":s.used,"mediaBytes":s.media_used()})).collect::<Vec<_>>();
            return Ok(json(200, &serde_json::json!({"streams":rows})));
        }
        if segments == ["sync", "v1", "account-format"] {
            let q = query(q, &["deviceId"])?;
            self.admit(
                token,
                owner,
                sid,
                q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
            )?;
            let state = &mut self.owners.get_mut(&owner).expect("session owner").format;
            match method {
                "GET" => (),
                "POST" => {
                    let update: FormatUpdate = parse(body)?;
                    if update.record.key_version == 0
                        || update.record.ciphertext.len() != 60
                        || b64_decode(&update.record.ciphertext).map_or(true, |bytes| {
                            bytes.len() != privatale_core::format_v1::RECORD_BYTES
                        })
                    {
                        return Err(fail(400, "invalid_request"));
                    }
                    if update.expected_revision != state.revision || state.revision >= MAX_SEQ {
                        return Err(fail(409, "format_conflict"));
                    }
                    state.revision += 1;
                    state.record = Some(update.record);
                }
                _ => return Err(fail(404, "not_found")),
            }
            return Ok(json(200, state));
        }
        let mut segments = segments;
        let mut stream_id = owner;
        if matches!(segments.as_slice(), ["sync" | "blobs", "v2", _, ..]) {
            stream_id = id(segments[2])?;
            segments.remove(2);
            segments[1] = "v1";
            if segments.as_slice() == ["sync", "v1", "account"] {
                return Err(fail(404, "not_found"));
            }
        }
        match (method, segments.as_slice()) {
            ("POST", ["sync", "v1", "push"]) => {
                let r: PushRequest = parse(body)?;
                let (device, _) = self.admit_stream(token, owner, sid, stream_id, &r.device_id)?;
                self.write_stream(owner, stream_id, |s, total, quota, now, _| {
                    Self::push(s, total, quota, now, device, r.items)
                })
            }
            ("GET", ["sync", "v1", "pull"]) => {
                let q = query(q, &["deviceId", "since", "limit"])?;
                let (device, _) = self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let since = number(&q, "since", None)?;
                let limit = number(&q, "limit", Some(u64::from(DEFAULT_PULL_ITEMS)))?;
                if limit == 0 || limit > u64::from(MAX_PULL_ITEMS) {
                    return Err(fail(400, "invalid_request"));
                }
                // SYNC-08: whichever request noticed the pause, this pull is
                // the one that reports it (once).
                let expired = self.stream_mut(owner, stream_id).is_some_and(|s| {
                    std::mem::take(&mut s.progress.entry(device).or_default().expired)
                });
                Self::pull(
                    self.stream(owner, stream_id).unwrap_or(&Stream::new()),
                    since,
                    limit as usize,
                    expired,
                )
            }
            ("GET", ["sync", "v1", "checkpoint"]) => {
                let q = query(q, &["deviceId", "afterDoc"])?;
                self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let after = q.get("afterDoc").map(|a| id(a)).transpose()?;
                Ok(Self::checkpoint(
                    self.stream(owner, stream_id).unwrap_or(&Stream::new()),
                    after,
                ))
            }
            ("GET", ["sync", "v1", "account"]) => {
                let q = query(q, &["deviceId"])?;
                self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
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
                let (device, _) = self.admit_stream(token, owner, sid, stream_id, &r.device_id)?;
                self.write_stream(owner, stream_id, |s, total, quota, now, crash| {
                    Self::snapshot(s, total, quota, now, crash, device, r)
                })
            }
            ("POST", ["sync", "v1", "ack"]) => {
                let r: AckRequest = parse(body)?;
                let (device, _) = self.admit_stream(token, owner, sid, stream_id, &r.device_id)?;
                if r.seq >= self.stream(owner, stream_id).map_or(1, |s| s.next_seq) {
                    return Err(fail(400, "invalid_request"));
                }
                if let Some(s) = self.stream_mut(owner, stream_id) {
                    let progress = s.progress.entry(device).or_default();
                    progress.ack = progress.ack.max(r.seq);
                }
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            ("GET", ["devices", "v1"]) => {
                let q = query(q, &["deviceId", "after"])?;
                let after = q.get("after").map(|s| id(s)).transpose()?;
                self.admit(
                    token,
                    owner,
                    sid,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let now = self.now;
                let o = &self.owners[&owner];
                let mut rows = o.devices.range((
                    after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
                    std::ops::Bound::Unbounded,
                ));
                let devices: Vec<_> = rows
                    .by_ref()
                    .take(MAX_LISTED)
                    .map(|(id, d)| DeviceInfo {
                        self_revocation: d.self_revocation.clone(),
                        revoked_by_other: d.revoked_by_other,
                        device_id: uuid_string(id),
                        status: if d.revoked { "revoked" } else { "active" }.into(),
                        last_seen_at: rfc3339(d.last_seen),
                        stale: now - d.last_seen >= STALE,
                        pushed_seq: o.main.progress.get(id).map_or(0, |p| p.pushed),
                        public_key: d.key.as_ref().map(|k| k.0.clone()),
                        key_proof: d.key.as_ref().map(|k| k.1.clone()),
                        proof_key_version: d.key.as_ref().map(|k| k.2),
                    })
                    .collect();
                let next_after = rows
                    .next()
                    .and_then(|_| devices.last().map(|d| d.device_id.clone()));
                Ok(json(
                    200,
                    &DevicesResponse {
                        devices,
                        next_after,
                    },
                ))
            }
            ("POST", ["devices", "v1", "self-revoke"]) => {
                let r: SelfRevokeRequest = parse(body)?;
                if r.self_revocation.key_version == 0
                    || !b64_decode(&r.self_revocation.proof).is_ok_and(|v| v.len() == 32)
                {
                    return Err(fail(400, "invalid_request"));
                }
                let (device, _) = self.admit(token, owner, sid, &r.device_id)?;
                let account = self.owners.get_mut(&owner).expect("owner");
                let current = account
                    .envelopes
                    .values()
                    .filter(|e| e.recipient_type == "recovery")
                    .map(|e| e.key_version)
                    .max()
                    .unwrap_or(1);
                if current != r.self_revocation.key_version {
                    return Err(fail(409, "envelope_conflict"));
                }
                let d = account.devices.get_mut(&device).expect("admitted");
                d.revoked = true;
                d.self_revocation = Some(r.self_revocation);
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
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
                if !d.revoked {
                    d.revoked_by_other = true;
                }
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
                self.admit_stream(token, owner, sid, stream_id, &r.device_id)?;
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
                let account = self.owners.get_mut(&owner).expect("authenticated");
                account.expire_staging(now);
                let total = account.media_total();
                let quota = account.media_quota;
                if account
                    .modules
                    .get(&stream_id)
                    .and_then(|s| s.blobs.get(&blob))
                    .is_some_and(|b| b.deleted)
                {
                    return Err(fail(410, "blob_deleted"));
                }
                if stream_id != owner && account.module_slots_full_for(&stream_id) {
                    return Err(fail(409, "stream_limit"));
                }
                if total + r.total_size > quota
                    && !self
                        .stream(owner, stream_id)
                        .is_some_and(|s| s.blobs.contains_key(&blob))
                {
                    return Err((
                        507,
                        ErrorBody {
                            error: "quota_exceeded".into(),
                            min_seq: None,
                            used_bytes: Some(total),
                            quota_bytes: Some(quota),
                        },
                    ));
                }
                let account = self.owners.get_mut(&owner).unwrap();
                let o = if stream_id == owner {
                    &mut account.main
                } else {
                    account.modules.entry(stream_id).or_insert_with(Stream::new)
                };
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
                self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let n = number(&HashMap::from([("n".into(), n.to_string())]), "n", None)?;
                let now = self.now;
                let o = self
                    .stream_mut(owner, stream_id)
                    .ok_or(fail(404, "not_found"))?;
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
                self.admit_stream(token, owner, sid, stream_id, &r.device_id)?;
                let blob = id(blob)?;
                let now = self.now;
                let o = self
                    .stream_mut(owner, stream_id)
                    .ok_or(fail(404, "not_found"))?;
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
                self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let n = number(&HashMap::from([("n".into(), n.to_string())]), "n", None)?;
                let now = self.now;
                let o = self
                    .stream_mut(owner, stream_id)
                    .ok_or(fail(404, "not_found"))?;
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
                self.admit_stream(
                    token,
                    owner,
                    sid,
                    stream_id,
                    q.get("deviceId").ok_or(fail(400, "invalid_request"))?,
                )?;
                let blob = id(blob)?;
                let now = self.now;
                let o = self
                    .stream_mut(owner, stream_id)
                    .ok_or(fail(404, "not_found"))?;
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
                // A rotation may have listed devices just before self-revocation.
                // Reject the whole batch so a retry builds a fresh recipient set.
                for e in &r.envelopes {
                    if e.recipient_type == "device"
                        && o.devices
                            .get(&id(&e.recipient_id)?)
                            .and_then(|d| d.self_revocation.as_ref())
                            .is_some_and(|r| e.key_version > r.key_version)
                    {
                        return Err(fail(409, "envelope_conflict"));
                    }
                }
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
                let initial = |e: &Envelope| e.recipient_type == "recovery" && e.key_version == 1;
                let mut roots = missing.iter().filter(|e| initial(e));
                if let Some(e) = roots.next() {
                    if roots.next().is_some() || live.values().any(initial) {
                        return Err(fail(409, "envelope_conflict"));
                    }
                    if o.has_vault_data() {
                        return Err(fail(409, "vault_conflict"));
                    }
                    let frame =
                        b64_decode(&e.ciphertext).map_err(|_| fail(400, "invalid_request"))?;
                    if e.envelope_id != e.recipient_id
                        || frame.len() != 300
                        || !frame.starts_with(b"PTR1")
                    {
                        return Err(fail(400, "invalid_request"));
                    }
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
                idle
            }
            None => {
                o.devices.insert(
                    device,
                    Device {
                        self_revocation: None,
                        revoked_by_other: false,
                        session: sid,
                        revoked: false,
                        last_seen: now,
                        key: None,
                        held: 0,
                    },
                );
                false
            }
        };
        session.device = Some(device);
        Ok((device, idle))
    }

    fn admit_stream(
        &mut self,
        token: &str,
        owner: [u8; 16],
        sid: u64,
        stream: [u8; 16],
        raw: &str,
    ) -> Result<([u8; 16], bool), Fail> {
        let result = self.admit(token, owner, sid, raw)?;
        let now = self.now;
        if let Some(s) = self.stream_mut(owner, stream) {
            s.progress.entry(result.0).or_default().touch(now);
        }
        Ok(result)
    }
    fn stream(&self, owner: [u8; 16], id: [u8; 16]) -> Option<&Stream> {
        let o = &self.owners[&owner];
        if owner == id {
            Some(&o.main)
        } else {
            o.modules.get(&id)
        }
    }
    fn stream_mut(&mut self, owner: [u8; 16], id: [u8; 16]) -> Option<&mut Stream> {
        let o = self.owners.get_mut(&owner)?;
        if owner == id {
            Some(&mut o.main)
        } else {
            o.modules.get_mut(&id)
        }
    }
    fn write_stream(
        &mut self,
        owner: [u8; 16],
        id: [u8; 16],
        write: impl FnOnce(&mut Stream, u64, u64, u64, &mut bool) -> Result<Response, Fail>,
    ) -> Result<Response, Fail> {
        let o = self.owners.get_mut(&owner).expect("authenticated");
        o.expire_staging(self.now);
        let total = o.used_total();
        let quota = o.quota;
        if owner == id {
            return write(&mut o.main, total, quota, self.now, &mut self.crash_once);
        }
        if o.module_slots_full_for(&id) {
            return Err(fail(409, "stream_limit"));
        }
        let s = o.modules.entry(id).or_insert_with(Stream::new);
        let r = write(s, total, quota, self.now, &mut self.crash_once);
        if s.next_seq == 1 && s.blobs.is_empty() {
            o.modules.remove(&id);
        }
        r
    }
    fn push(
        o: &mut Stream,
        total: u64,
        quota: u64,
        now: u64,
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
        if total + new_bytes > quota {
            return Err((
                507,
                ErrorBody {
                    error: "quota_exceeded".into(),
                    min_seq: None,
                    used_bytes: Some(total),
                    quota_bytes: Some(quota),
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
                initial: false,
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
            let unseen = |o: &Stream| {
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
            let p = o.progress.entry(device).or_default();
            p.touch(now);
            p.pushed = seq;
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

    fn pull(o: &Stream, since: u64, limit: usize, idle: bool) -> Result<Response, Fail> {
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
    fn checkpoint(o: &Stream, after: Option<[u8; 16]>) -> Response {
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
        o: &mut Stream,
        total: u64,
        quota: u64,
        now: u64,
        crash_once: &mut bool,
        device: [u8; 16],
        req: SnapshotRequest,
    ) -> Result<Response, Fail> {
        let item = req.item;
        let v = item.validate().map_err(|_| fail(400, "invalid_request"))?;
        if v.kind != Kind::Snapshot || (req.create_only && v.covers != Some(0)) {
            return Err(fail(400, "invalid_request"));
        }
        let crash = std::mem::take(crash_once);
        o.expire_uploads(now);
        let covers = v.covers.expect("validated snapshot");
        let blob = match v.body {
            Body::Blob(b) => Some(b),
            Body::Inline(_) => None,
        };
        let stored = Stored {
            initial: req.create_only,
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
        match o.docs.get(&v.doc_id) {
            Some(_) if req.create_only => return Err(fail(409, "document_exists")),
            Some(d) if d.purged.is_some() => return Err(fail(409, "doc_purged")),
            Some(d) if v.epoch != d.epoch => return Err(fail(409, "stale_epoch")),
            None if !req.create_only => return Err(fail(400, "invalid_request")),
            _ => {}
        }
        if covers >= o.next_seq {
            return Err(fail(400, "invalid_request"));
        }
        if blob.is_some_and(|b| !o.blob_usable(b, v.item_id)) {
            return Err(fail(409, "blob_missing"));
        }
        if total + stored.size > quota {
            return Err((
                507,
                ErrorBody {
                    error: "quota_exceeded".into(),
                    min_seq: None,
                    used_bytes: Some(total),
                    quota_bytes: Some(quota),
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
        let p = o.progress.entry(device).or_default();
        p.touch(now);
        p.pushed = seq;
        let doc = o.docs.entry(v.doc_id).or_insert(Doc {
            epoch: v.epoch,
            ..Doc::default()
        });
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
    fn compact(o: &mut Stream, doc: [u8; 16]) {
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

#[cfg(test)]
mod v2_tests {
    use super::*;
    use serde_json::{Value, json};
    fn call(
        s: &mut MemoryServer,
        method: &str,
        path: &str,
        token: &str,
        body: Value,
    ) -> (u16, Value) {
        let r = s.handle(
            method,
            path,
            Some(token),
            &serde_json::to_vec(&body).unwrap(),
        );
        (
            r.status,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
        )
    }
    fn name(n: u8) -> String {
        uuid_string(&[n; 16])
    }
    fn push(s: &mut MemoryServer, stream: u8, token: &str, item: u8) -> (u16, Value) {
        call(
            s,
            "POST",
            &format!("/sync/v2/{}/push", name(stream)),
            token,
            json!({"deviceId":name(7),"items":[{"docId":name(8),"itemId":name(item),"kind":"change","epoch":1,"keyVersion":1,"formatVersion":1,"payload":"UFRJMQ=="}]}),
        )
    }
    #[test]
    fn owners_with_same_stream_never_share_log_or_listing() {
        let mut s = MemoryServer::new();
        s.issue_session([1; 16], "a");
        s.issue_session([2; 16], "b");
        assert_eq!(push(&mut s, 3, "a", 4).0, 200);
        let list = format!("/sync/v2/streams?deviceId={}", name(7));
        let pull = format!("/sync/v2/{}/pull?deviceId={}&since=0", name(3), name(7));
        assert_eq!(
            call(&mut s, "GET", &list, "a", Value::Null).1["streams"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            call(&mut s, "GET", &list, "b", Value::Null).1["streams"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            call(&mut s, "GET", &pull, "b", Value::Null).1["items"],
            json!([])
        );
        assert_eq!(push(&mut s, 3, "b", 5).0, 200);
        for (token, item) in [("a", 4), ("b", 5)] {
            let rows = call(&mut s, "GET", &pull, token, Value::Null).1;
            assert_eq!(rows["items"][0]["itemId"], name(item));
            assert_eq!(rows["items"].as_array().unwrap().len(), 1);
        }
        assert_eq!(push(&mut s, 1, "a", 6).0, 200);
        assert_eq!(
            call(
                &mut s,
                "GET",
                &format!("/sync/v1/pull?deviceId={}&since=0", name(7)),
                "a",
                Value::Null
            )
            .1["items"][0]["itemId"],
            name(6)
        );
    }
    #[test]
    fn stream_limit_and_shared_quota() {
        let mut s = MemoryServer::new();
        s.issue_session([1; 16], "a");
        s.set_quota([1; 16], 4);
        assert_eq!(push(&mut s, 2, "a", 4).0, 200);
        assert_eq!(push(&mut s, 1, "a", 5).0, 507);
        s.set_quota([1; 16], 1000);
        for n in 3..=32 {
            assert_eq!(push(&mut s, n, "a", 4).0, 200);
        }
        assert_eq!(push(&mut s, 33, "a", 4).1["error"], "stream_limit");
        assert_eq!(push(&mut s, 2, "a", 5).0, 200);
    }
    #[test]
    fn stream_idle_is_independent() {
        let mut s = MemoryServer::new();
        s.issue_session([1; 16], "a");
        for n in 1..=3 {
            assert_eq!(push(&mut s, n, "a", 4).0, 200);
        }
        let pull = |s: &mut MemoryServer, n| {
            call(
                s,
                "GET",
                &format!("/sync/v2/{}/pull?deviceId={}&since=0", name(n), name(7)),
                "a",
                Value::Null,
            )
            .0
        };
        s.advance(50 * DAY);
        assert_eq!(pull(&mut s, 1), 200);
        s.advance(41 * DAY);
        assert_eq!(pull(&mut s, 99), 200);
        assert_eq!(pull(&mut s, 1), 200);
        for n in [2, 3] {
            assert_eq!(pull(&mut s, n), 410);
            assert_eq!(pull(&mut s, n), 200);
        }
    }
    #[test]
    fn blob_stream_isolation_quota_and_staging_slots() {
        let mut s = MemoryServer::new();
        s.issue_session([1; 16], "a");
        s.issue_session([2; 16], "b");
        let req = json!({"deviceId":name(7),"blobId":name(10),"purpose":"media","totalSize":1,"chunkCount":1,"ciphertextSha256":b64_encode(&privatale_core::sha256(b"x"))});
        let start = |s: &mut MemoryServer, n| {
            call(
                s,
                "POST",
                &format!("/blobs/v2/{}", name(n)),
                "a",
                req.clone(),
            )
            .0
        };
        s.set_media_quota([1; 16], 1);
        assert_eq!(start(&mut s, 2), 204);
        assert_eq!(start(&mut s, 3), 507);
        let base = format!("/blobs/v2/{}/{}", name(2), name(10));
        let chunk = format!("{base}/chunks/0?deviceId={}", name(7));
        assert_eq!(s.handle("PUT", &chunk, Some("a"), b"x").status, 204);
        assert_eq!(
            call(
                &mut s,
                "POST",
                &format!("{base}/commit"),
                "a",
                json!({"deviceId":name(7)})
            )
            .0,
            204
        );
        assert_eq!(s.handle("GET", &chunk, Some("a"), &[]).body, b"x");
        assert_eq!(s.handle("GET", &chunk, Some("b"), &[]).status, 404);
        s.set_media_quota([1; 16], 100);
        for n in 3..=32 {
            assert_eq!(start(&mut s, n), 204);
        }
        assert_eq!(push(&mut s, 33, "a", 5).1["error"], "stream_limit");
        assert_eq!(
            s.handle(
                "DELETE",
                &format!("{base}?deviceId={}", name(7)),
                Some("a"),
                &[]
            )
            .status,
            204
        );
        assert_eq!(push(&mut s, 33, "a", 5).0, 200);
        assert_eq!(start(&mut s, 2), 410);
        assert_eq!(push(&mut s, 2, "a", 6).1["error"], "stream_limit");
        s.advance(2 * DAY);
        assert_eq!(push(&mut s, 34, "a", 6).0, 200);
    }
}
