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

//! Typed `/sync/v1` client over any [`Exchange`]: the same JSON code path talks
//! to the in-memory reference server and to a real HTTPS server.
#[cfg(any(target_os = "linux", feature = "reference-server"))]
use super::server::MemoryServer;
use super::wire::*;
use privatale_core::operations::store::{Delivery, EncryptedItem};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(any(target_os = "linux", feature = "reference-server"))]
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

use privatale_core::ports::SessionProvider;
pub use privatale_core::ports::{SyncError, SyncTransport as Exchange};

#[cfg(any(target_os = "linux", feature = "reference-server"))]
/// The reference server shared between simulated devices (and threads).
#[derive(Clone, Default)]
pub struct Shared(pub Arc<Mutex<MemoryServer>>);

#[cfg(any(target_os = "linux", feature = "reference-server"))]
impl Shared {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(MemoryServer::new())))
    }
}

#[cfg(any(target_os = "linux", feature = "reference-server"))]
impl Exchange for Shared {
    fn send(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        let r = self.0.lock().map_err(|_| SyncError::Transient)?.handle(
            method,
            target,
            Some(bearer),
            body.unwrap_or(&[]),
        );
        Ok((r.status, r.body))
    }
}

/// What a blob holds (§7): a large item's stream, or an attachment's file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Item,
    Media,
}

impl Purpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Purpose::Item => "item",
            Purpose::Media => "media",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushStatus {
    Stored,
    Duplicate,
    DocPurged,
    StaleEpoch,
    /// An `epoch` item made without a retained item of its document (§5.1).
    StaleBase,
    EpochAhead,
    ItemConflict,
    BlobMissing,
    NotProcessed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushOutcome {
    pub item_id: [u8; 16],
    pub seq: Option<u64>,
    pub status: PushStatus,
}

pub struct Page {
    pub deliveries: Vec<Delivery>,
    pub next_since: u64,
    pub head_seq: u64,
    pub more: bool,
}

pub struct CheckpointData {
    pub covers: u64,
    pub snapshots: Vec<Delivery>,
    pub purged: Vec<[u8; 16]>,
    pub head_seq: u64,
}

/// One checked checkpoint page (§5.3).
pub struct CheckpointPage {
    pub covers: u64,
    pub snapshots: Vec<Delivery>,
    pub purged: Vec<[u8; 16]>,
    pub head_seq: u64,
    /// The page's last document, present exactly when more pages follow.
    pub next_doc: Option<[u8; 16]>,
}

pub struct Client<E: Exchange> {
    stream: Option<[u8; 16]>,
    ex: E,
    session: Box<dyn SessionProvider + Send + Sync>,
    device: [u8; 16],
    owner: [u8; 16],
}

pub const CHECKPOINT_ATTEMPTS: usize = 4;
pub const MAX_CHECKPOINT_PAGES: usize = 100_000;

fn status_error(status: u16, body: &[u8]) -> SyncError {
    let e: Option<ErrorBody> = serde_json::from_slice(body).ok();
    let code = e.as_ref().map_or("", |e| e.error.as_str());
    match (status, code) {
        (401, _) => SyncError::Unauthenticated,
        (403, "device_revoked") => SyncError::DeviceRevoked,
        (403, _) => SyncError::DeviceMismatch,
        (404, _) => SyncError::NotFound,
        (409, "stream_limit") => SyncError::StreamLimit,
        (409, "doc_purged") => SyncError::DocPurged,
        (409, "stale_epoch") => SyncError::StaleEpoch,
        (409, "cursor_ahead") => SyncError::CursorAhead,
        (409, "blob_missing") => SyncError::BlobMissing,
        (409, "blob_mismatch") => SyncError::BlobMismatch,
        (409, _) => SyncError::Conflict,
        (410, "blob_deleted") => SyncError::BlobDeleted,
        (410, "cursor_expired") => match e.and_then(|e| e.min_seq) {
            Some(min_seq) if min_seq <= MAX_SEQ => SyncError::CursorExpired { min_seq },
            _ => SyncError::Protocol,
        },
        (413, "envelope_limit") => SyncError::EnvelopeLimit,
        (413, _) => SyncError::BatchTooLarge,
        (507, "quota_exceeded") => {
            let e = e.expect("code implies body");
            match (e.used_bytes, e.quota_bytes) {
                (Some(used), Some(quota)) => SyncError::QuotaExceeded { used, quota },
                _ => SyncError::Protocol,
            }
        }
        (429, _) | (500..=599, _) => SyncError::Transient,
        (400, _) => SyncError::InvalidRequest,
        _ => SyncError::Protocol,
    }
}

impl<E: Exchange> Client<E> {
    pub fn new(ex: E, token: Zeroizing<String>, device: [u8; 16], owner: [u8; 16]) -> Self {
        Self::with_session(ex, token, device, owner)
    }

    pub fn with_session(
        ex: E,
        session: impl SessionProvider + Send + Sync + 'static,
        device: [u8; 16],
        owner: [u8; 16],
    ) -> Self {
        Self {
            ex,
            stream: None,
            session: Box::new(session),
            device,
            owner,
        }
    }

    /// Select a v2 data namespace; account, device and key requests remain global.
    pub fn select_stream(&mut self, id: Option<[u8; 16]>) {
        self.stream = id;
    }
    pub fn stream_id(&self) -> [u8; 16] {
        self.stream.unwrap_or(self.owner)
    }
    fn route(&self, path: &str) -> String {
        if let Some(id) = self.stream {
            for root in ["sync", "blobs"] {
                let v1 = format!("/{root}/v1");
                if let Some(rest) = path.strip_prefix(&v1)
                    && !rest.starts_with("/account?")
                    && !rest.starts_with("/account-format?")
                {
                    return format!("/{root}/v2/{}{rest}", uuid_string(&id));
                }
            }
        }
        path.to_owned()
    }
    pub fn stream_progress(
        &mut self,
    ) -> Result<Option<std::collections::BTreeMap<[u8; 16], u64>>, SyncError> {
        #[derive(serde::Deserialize)]
        struct List {
            streams: Vec<Row>,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Row {
            stream_id: String,
            pushed_seq: u64,
            head_seq: u64,
        }
        let target = format!("/sync/v2/streams?{}", self.device_query());
        let list = match self.call::<List>("GET", &target, None::<&()>, 200) {
            Ok(Some(list)) => list,
            Err(SyncError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
            _ => return Err(SyncError::Protocol),
        };
        let mut out = std::collections::BTreeMap::new();
        for r in list.streams {
            let id = parse_uuid(&r.stream_id).map_err(|_| SyncError::Protocol)?;
            if r.pushed_seq >= r.head_seq
                || r.head_seq > MAX_SEQ + 1
                || out.insert(id, r.pushed_seq).is_some()
            {
                return Err(SyncError::Protocol);
            }
        }
        if !out.contains_key(&self.owner) || out.len() > 32 {
            return Err(SyncError::Protocol);
        }
        Ok(Some(out))
    }
    pub fn device(&self) -> [u8; 16] {
        self.device
    }

    pub fn account_format(&mut self) -> Result<FormatState, SyncError> {
        let path = format!("/sync/v1/account-format?{}", self.device_query());
        let state: FormatState = self
            .call("GET", &path, None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        if state.revision > MAX_SEQ || (state.revision == 0) != state.record.is_none() {
            return Err(SyncError::Protocol);
        }
        Ok(state)
    }
    pub fn compare_set_format(
        &mut self,
        expected_revision: u64,
        record: FormatRecord,
    ) -> Result<(), SyncError> {
        let path = format!("/sync/v1/account-format?{}", self.device_query());
        let update = FormatUpdate {
            expected_revision,
            record,
        };
        let state: FormatState = self
            .call("POST", &path, Some(&update), 200)?
            .ok_or(SyncError::Protocol)?;
        if expected_revision >= MAX_SEQ
            || state.revision != expected_revision + 1
            || state.record.as_ref() != Some(&update.record)
        {
            return Err(SyncError::Protocol);
        }
        Ok(())
    }

    fn device_query(&self) -> String {
        format!("deviceId={}", uuid_string(&self.device))
    }

    // Keep ownership of the serialized request across renewal. A transport
    // interruption is ambiguous and must go back to the durable sync loop.
    fn request(
        &mut self,
        method: &str,
        target: &str,
        body: Body<'_>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        let mut send = |token: &str| match body {
            Body::Json(bytes) => self.ex.send(method, target, token, bytes),
            Body::Octets(bytes) => self.ex.send_octets(method, target, token, bytes),
        };
        match send(self.session.bearer()) {
            Ok((401, _)) | Err(SyncError::Unauthenticated) => {
                self.session.refresh()?;
                send(self.session.bearer())
            }
            result => result,
        }
    }

    fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        target: &str,
        body: Option<&impl Serialize>,
        expect: u16,
    ) -> Result<Option<T>, SyncError> {
        let target = self.route(target);
        let bytes = body.map(|b| serde_json::to_vec(b).expect("serializable"));
        let (status, out) = self.request(method, &target, Body::Json(bytes.as_deref()))?;
        if status != expect {
            return Err(status_error(status, &out));
        }
        if expect == 204 {
            return Ok(None);
        }
        serde_json::from_slice(&out)
            .map(Some)
            .map_err(|_| SyncError::Protocol)
    }

    pub fn push(&mut self, items: &[EncryptedItem]) -> Result<(Vec<PushOutcome>, u64), SyncError> {
        self.push_based(items, &vec![None; items.len()])
    }

    /// Push with each `epoch` item's `baseSeq` (§3): `bases[i]` belongs to
    /// `items[i]` and is `None` for every other kind.
    pub fn push_based(
        &mut self,
        items: &[EncryptedItem],
        bases: &[Option<u64>],
    ) -> Result<(Vec<PushOutcome>, u64), SyncError> {
        if bases.len() != items.len() {
            return Err(SyncError::InvalidRequest);
        }
        let req = PushRequest {
            device_id: uuid_string(&self.device),
            items: items
                .iter()
                .zip(bases)
                .map(|(i, b)| Item::from_encrypted(i).with_base(*b))
                .collect(),
        };
        let r: PushResponse = self
            .call("POST", "/sync/v1/push", Some(&req), 200)?
            .ok_or(SyncError::Protocol)?;
        if r.results.len() != items.len() || r.head_seq > MAX_SEQ + 1 {
            return Err(SyncError::Protocol);
        }
        let mut out = Vec::new();
        // §5.1: stored or duplicate items, then at most one refusal followed
        // only by `not_processed`. Anything else (`not_processed` with no
        // refusal before it, Н14) is a broken server, never a reason to resend.
        let mut refused = false;
        for (res, item) in r.results.iter().zip(items) {
            if parse_uuid(&res.item_id).ok() != Some(item.context.item_id) {
                return Err(SyncError::Protocol);
            }
            let status = match res.status.as_str() {
                "stored" => PushStatus::Stored,
                "duplicate" => PushStatus::Duplicate,
                "rejected:doc_purged" => PushStatus::DocPurged,
                "rejected:stale_epoch" => PushStatus::StaleEpoch,
                "rejected:stale_base" => PushStatus::StaleBase,
                "rejected:epoch_ahead" => PushStatus::EpochAhead,
                "rejected:item_conflict" => PushStatus::ItemConflict,
                "rejected:blob_missing" => PushStatus::BlobMissing,
                "rejected:not_processed" => PushStatus::NotProcessed,
                _ => return Err(SyncError::Protocol),
            };
            let accepted = matches!(status, PushStatus::Stored | PushStatus::Duplicate);
            match (status == PushStatus::NotProcessed, refused) {
                (true, true) => {}
                (false, false) => refused = !accepted,
                _ => return Err(SyncError::Protocol),
            }
            match res.seq {
                Some(s) if accepted && s >= 1 && s < r.head_seq => {}
                None if !accepted => {}
                _ => return Err(SyncError::Protocol),
            }
            out.push(PushOutcome {
                item_id: item.context.item_id,
                seq: res.seq,
                status,
            });
        }
        Ok((out, r.head_seq))
    }

    pub fn pull(&mut self, since: u64, limit: u32) -> Result<Page, SyncError> {
        let target = format!(
            "/sync/v1/pull?{}&since={since}&limit={limit}",
            self.device_query()
        );
        let r: PullResponse = self
            .call("GET", &target, None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        if r.next_since < since
            || r.head_seq > MAX_SEQ + 1
            || (r.next_since >= r.head_seq && r.next_since != since)
            || r.items.len() > limit as usize
        {
            return Err(SyncError::Protocol);
        }
        let mut last = since;
        let mut deliveries = Vec::new();
        for i in &r.items {
            if i.seq <= last || i.seq > r.next_since {
                return Err(SyncError::Protocol);
            }
            last = i.seq;
            deliveries.push(i.to_delivery(self.owner).map_err(|_| SyncError::Protocol)?);
        }
        if r.more && (r.items.is_empty() || last != r.next_since) {
            return Err(SyncError::Protocol);
        }
        Ok(Page {
            deliveries,
            next_since: r.next_since,
            head_seq: r.head_seq,
            more: r.more,
        })
    }

    /// The whole checkpoint (§5.3): every page, all with the same `covers`.
    /// A compaction between two pages changes it; the pages are then fetched
    /// again, a few times, before giving up as `Transient`.
    pub fn checkpoint(&mut self) -> Result<CheckpointData, SyncError> {
        for _ in 0..CHECKPOINT_ATTEMPTS {
            if let Some(c) = self.checkpoint_pages()? {
                return Ok(c);
            }
        }
        Err(SyncError::Transient)
    }

    /// One raw checkpoint page (conformance checks the paging itself).
    pub fn checkpoint_page(
        &mut self,
        after: Option<[u8; 16]>,
    ) -> Result<CheckpointResponse, SyncError> {
        let mut target = format!("/sync/v1/checkpoint?{}", self.device_query());
        if let Some(a) = after {
            target.push_str(&format!("&afterDoc={}", uuid_string(&a)));
        }
        self.call("GET", &target, None::<&()>, 200)?
            .ok_or(SyncError::Protocol)
    }

    /// One checkpoint page, checked against the contract (§5.3): snapshots
    /// cover `covers`, documents are distinct and above `after`, and
    /// `next_doc` is the page's last document.
    pub fn checkpoint_page_checked(
        &mut self,
        after: Option<[u8; 16]>,
    ) -> Result<CheckpointPage, SyncError> {
        let r = self.checkpoint_page(after)?;
        let snapshots: Vec<Delivery> = r
            .snapshots
            .iter()
            .map(|i| i.to_delivery(self.owner).map_err(|_| SyncError::Protocol))
            .collect::<Result<_, _>>()?;
        if snapshots.iter().any(|d| {
            d.seq >= r.head_seq || d.item.context.covers_up_to_seq.is_none_or(|c| c < r.covers)
        }) || r.covers >= r.head_seq.max(1)
            || r.head_seq > MAX_SEQ + 1
        {
            return Err(SyncError::Protocol);
        }
        let purged: Vec<[u8; 16]> = r
            .purged
            .iter()
            .map(|p| parse_uuid(p).map_err(|_| SyncError::Protocol))
            .collect::<Result<_, _>>()?;
        // Pages hold distinct documents above `after`, in order.
        let mut docs: Vec<[u8; 16]> = snapshots
            .iter()
            .map(|d| d.item.context.doc_id)
            .chain(purged.iter().copied())
            .collect();
        docs.sort_unstable();
        if docs.windows(2).any(|w| w[0] == w[1])
            || docs.first().is_some_and(|d| after.is_some_and(|a| *d <= a))
        {
            return Err(SyncError::Protocol);
        }
        let next_doc = match r.next_doc {
            None => None,
            Some(n) => {
                let n = parse_uuid(&n).map_err(|_| SyncError::Protocol)?;
                if docs.last() != Some(&n) {
                    return Err(SyncError::Protocol);
                }
                Some(n)
            }
        };
        Ok(CheckpointPage {
            covers: r.covers,
            snapshots,
            purged,
            head_seq: r.head_seq,
            next_doc,
        })
    }

    fn checkpoint_pages(&mut self) -> Result<Option<CheckpointData>, SyncError> {
        let mut after: Option<[u8; 16]> = None;
        let mut whole: Option<CheckpointData> = None;
        for _ in 0..MAX_CHECKPOINT_PAGES {
            let page = self.checkpoint_page_checked(after)?;
            match &mut whole {
                None => {
                    whole = Some(CheckpointData {
                        covers: page.covers,
                        snapshots: page.snapshots,
                        purged: page.purged,
                        head_seq: page.head_seq,
                    })
                }
                Some(c) if c.covers != page.covers => return Ok(None),
                Some(c) => {
                    c.snapshots.extend(page.snapshots);
                    c.purged.extend(page.purged);
                    c.head_seq = c.head_seq.max(page.head_seq);
                }
            }
            match page.next_doc {
                None => return Ok(whole),
                Some(n) => after = Some(n),
            }
        }
        Err(SyncError::Protocol)
    }

    /// Returns `(seq, duplicate)`.
    pub fn snapshot(&mut self, item: &EncryptedItem) -> Result<(u64, bool), SyncError> {
        self.write_snapshot(item, false)
    }

    pub fn initial_snapshot(&mut self, item: &EncryptedItem) -> Result<(u64, bool), SyncError> {
        self.write_snapshot(item, true)
    }

    fn write_snapshot(
        &mut self,
        item: &EncryptedItem,
        create_only: bool,
    ) -> Result<(u64, bool), SyncError> {
        let req = SnapshotRequest {
            create_only,
            device_id: uuid_string(&self.device),
            item: Item::from_encrypted(item),
        };
        let r: SnapshotResponse = self
            .call("POST", "/sync/v1/snapshot", Some(&req), 200)?
            .ok_or(SyncError::Protocol)?;
        let dup = match r.status.as_str() {
            "stored" => false,
            "duplicate" => true,
            _ => return Err(SyncError::Protocol),
        };
        if parse_uuid(&r.item_id).ok() != Some(item.context.item_id)
            || r.seq == 0
            || r.seq >= r.head_seq
        {
            return Err(SyncError::Protocol);
        }
        Ok((r.seq, dup))
    }

    pub fn enrollment(&mut self) -> Result<([u8; 16], Option<Envelope>), SyncError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Probe {
            owner_id: String,
            root: Option<Envelope>,
        }
        let probe: Probe = self
            .call("GET", "/keys/v1/enrollment", None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        Ok((
            parse_uuid(&probe.owner_id).map_err(|_| SyncError::Protocol)?,
            probe.root,
        ))
    }

    /// The authenticated session's owner, used as the AAD `ownerId`.
    pub fn account(&mut self) -> Result<[u8; 16], SyncError> {
        let target = format!("/sync/v1/account?{}", self.device_query());
        let r: AccountResponse = self
            .call("GET", &target, None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        parse_uuid(&r.owner_id).map_err(|_| SyncError::Protocol)
    }

    pub fn takeover(
        &mut self,
        old: [u8; 16],
        sk: &[u8; 32],
        origin: &str,
        now: u64,
    ) -> Result<[u8; 16], SyncError> {
        use privatale_core::amk_v1::{device_public_key, p16_open};
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Session {
            owner_id: String,
            session_id: String,
        }
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Challenge {
            owner_id: String,
            device_id: String,
            old_session_id: String,
            new_session_id: String,
            challenge_id: String,
            expires_at: u64,
            frame: String,
        }
        let parse = |s: &str| parse_uuid(s).map_err(|_| SyncError::Protocol);
        let s: Session = self
            .call("GET", "/devices/v1/session", None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        let new = parse(&s.session_id)?;
        if parse(&s.owner_id)? != self.owner || new == [0; 16] {
            return Err(SyncError::Protocol);
        }
        // Includes retry after a committed confirm with a lost response/local save.
        match self.registered_binding() {
            Ok(Some(id)) if id == new => return Ok(new),
            Err(SyncError::DeviceMismatch) => (),
            Err(e) => return Err(e),
            _ => return Err(SyncError::Protocol),
        }
        let c: Challenge = self
            .call(
                "POST",
                "/devices/v1/takeover/challenge",
                Some(&serde_json::json!({"deviceId":uuid_string(&self.device)})),
                200,
            )?
            .ok_or(SyncError::Protocol)?;
        let id = parse(&c.challenge_id)?;
        if id == [0; 16]
            || old == new
            || parse(&c.owner_id)? != self.owner
            || parse(&c.device_id)? != self.device
            || parse(&c.old_session_id)? != old
            || parse(&c.new_session_id)? != new
            || c.expires_at <= now
            || c.expires_at > now.saturating_add(120)
        {
            return Err(SyncError::Protocol);
        }
        let mut context = [self.owner, self.device, old, new, id].concat();
        context.extend(c.expires_at.to_be_bytes());
        context.extend(device_public_key(sk).map_err(|_| SyncError::Protocol)?);
        context.extend(
            u16::try_from(origin.len())
                .map_err(|_| SyncError::Protocol)?
                .to_be_bytes(),
        );
        context.extend(origin.bytes());
        if c.frame.len() != 112
            || !c
                .frame
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(SyncError::Protocol);
        }
        let frame = b64_decode(&c.frame.replace('-', "+").replace('_', "/"))
            .map_err(|_| SyncError::Protocol)?;
        let proof = p16_open(sk, &context, &frame).map_err(|_| SyncError::Protocol)?;
        let payload = serde_json::json!({"challengeId":c.challenge_id,"proof":b64_encode(&proof).trim_end_matches('=').replace('+',"-").replace('/',"_")});
        let result = self.call::<serde_json::Value>(
            "POST",
            "/devices/v1/takeover/confirm",
            Some(&payload),
            204,
        );
        if self.registered_binding()? != Some(new) {
            return Err(result.err().unwrap_or(SyncError::Protocol));
        }
        Ok(new)
    }
    /// Authenticated read-only binding for an existing device. A legacy host lacks this route.
    pub fn registered_binding(&mut self) -> Result<Option<[u8; 16]>, SyncError> {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Binding {
            owner_id: String,
            device_id: String,
            session_id: String,
        }
        let target = format!("/devices/v1/binding?{}", self.device_query());
        let response: Binding = match self.call("GET", &target, None::<&()>, 200) {
            Err(SyncError::NotFound) => return Ok(None),
            other => other?.ok_or(SyncError::Protocol)?,
        };
        let id = |s: &str| parse_uuid(s).map_err(|_| SyncError::Protocol);
        let session = id(&response.session_id)?;
        if id(&response.owner_id)? != self.owner
            || id(&response.device_id)? != self.device
            || session == [0; 16]
        {
            return Err(SyncError::Protocol);
        }
        Ok(Some(session))
    }

    /// Replace the AAD owner after learning it from [`Client::account`].
    pub fn set_owner(&mut self, owner: [u8; 16]) {
        self.stream = None;
        self.owner = owner;
    }

    pub fn ack(&mut self, seq: u64) -> Result<(), SyncError> {
        let req = AckRequest {
            device_id: uuid_string(&self.device),
            seq,
        };
        self.call::<()>("POST", "/sync/v1/ack", Some(&req), 204)
            .map(|_| ())
    }

    pub fn devices(&mut self) -> Result<Vec<DeviceInfo>, SyncError> {
        let base = format!("/devices/v1?{}", self.device_query());
        let mut target = base.clone();
        let mut devices = Vec::new();
        let mut ids = std::collections::BTreeSet::new();
        loop {
            let page: DevicesResponse = self
                .call("GET", &target, None::<&()>, 200)?
                .ok_or(SyncError::Protocol)?;
            for d in &page.devices {
                let id = parse_uuid(&d.device_id).map_err(|_| SyncError::Protocol)?;
                if !ids.insert(id) {
                    return Err(SyncError::Protocol);
                }
            }
            devices.extend(page.devices);
            let Some(after) = page.next_after else {
                return Ok(devices);
            };
            if devices.last().is_none_or(|d| d.device_id != after)
                || target == format!("{base}&after={after}")
            {
                return Err(SyncError::Protocol);
            }
            target = format!("{base}&after={after}");
        }
    }

    pub fn self_revoke(&mut self, amk: &[u8; 32], version: u32) -> Result<(), SyncError> {
        let proof = self_revocation_proof(amk, version, self.owner, self.device);
        let req = SelfRevokeRequest {
            device_id: uuid_string(&self.device),
            self_revocation: SelfRevocation {
                key_version: version,
                proof: b64_encode(&*proof),
            },
        };
        self.call::<()>("POST", "/devices/v1/self-revoke", Some(&req), 204)
            .map(|_| ())
    }

    pub fn revoke(&mut self, device: [u8; 16]) -> Result<(), SyncError> {
        let req = DeviceRequest {
            device_id: uuid_string(&self.device),
        };
        let target = format!("/devices/v1/{}/revoke", uuid_string(&device));
        self.call::<()>("POST", &target, Some(&req), 204)
            .map(|_| ())
    }

    pub fn put_envelopes(&mut self, envelopes: Vec<Envelope>) -> Result<(), SyncError> {
        let req = EnvelopesRequest {
            device_id: uuid_string(&self.device),
            envelopes: envelopes.into_iter().map(EnvelopeEntry::from).collect(),
        };
        self.call::<()>("PUT", "/keys/v1/envelopes", Some(&req), 204)
            .map(|_| ())
    }

    /// §6.2: declare that this device durably holds every AMK version up to
    /// `key_version`. Send it only after the versions are saved; its device
    /// envelopes up to that version are then retired.
    pub fn declare_held(&mut self, key_version: u32) -> Result<(), SyncError> {
        let req = HeldRequest {
            device_id: uuid_string(&self.device),
            key_version,
        };
        self.call::<()>("POST", "/keys/v1/held", Some(&req), 204)
            .map(|_| ())
    }

    pub fn envelopes(&mut self, min_key_version: u32) -> Result<Vec<Envelope>, SyncError> {
        let target = format!(
            "/keys/v1/envelopes?{}&minKeyVersion={min_key_version}",
            self.device_query()
        );
        let r: EnvelopesResponse = self
            .call("GET", &target, None::<&()>, 200)?
            .ok_or(SyncError::Protocol)?;
        Ok(r.envelopes)
    }

    /// Register this device's X25519 key for device envelopes (§6).
    pub fn set_device_key(
        &mut self,
        public_key: &[u8; 32],
        proof: &[u8; 32],
        proof_key_version: u32,
    ) -> Result<(), SyncError> {
        let req = DeviceKeyRequest {
            device_id: uuid_string(&self.device),
            public_key: b64_encode(public_key),
            key_proof: b64_encode(proof),
            proof_key_version,
        };
        self.call::<()>("PUT", "/devices/v1/key", Some(&req), 204)
            .map(|_| ())
    }

    pub fn start_blob(
        &mut self,
        blob_id: [u8; 16],
        purpose: Purpose,
        total_size: u64,
        chunk_count: u64,
        sha256: &[u8; 32],
    ) -> Result<(), SyncError> {
        let req = BlobStartRequest {
            device_id: uuid_string(&self.device),
            blob_id: uuid_string(&blob_id),
            purpose: purpose.as_str().into(),
            total_size,
            chunk_count,
            ciphertext_sha256: b64_encode(sha256),
        };
        self.call::<()>("POST", "/blobs/v1", Some(&req), 204)
            .map(|_| ())
    }

    pub fn put_chunk(&mut self, blob_id: [u8; 16], n: u64, bytes: &[u8]) -> Result<(), SyncError> {
        let target = format!(
            "/blobs/v1/{}/chunks/{n}?{}",
            uuid_string(&blob_id),
            self.device_query()
        );
        let target = self.route(&target);
        let (status, out) = self.request("PUT", &target, Body::Octets(bytes))?;
        if status != 204 {
            return Err(status_error(status, &out));
        }
        Ok(())
    }

    pub fn commit_blob(&mut self, blob_id: [u8; 16]) -> Result<(), SyncError> {
        let req = DeviceRequest {
            device_id: uuid_string(&self.device),
        };
        let target = format!("/blobs/v1/{}/commit", uuid_string(&blob_id));
        self.call::<()>("POST", &target, Some(&req), 204)
            .map(|_| ())
    }

    pub fn get_chunk(&mut self, blob_id: [u8; 16], n: u64) -> Result<Vec<u8>, SyncError> {
        let target = format!(
            "/blobs/v1/{}/chunks/{n}?{}",
            uuid_string(&blob_id),
            self.device_query()
        );
        let target = self.route(&target);
        let (status, out) = self.request("GET", &target, Body::Json(None))?;
        if status != 200 {
            return Err(status_error(status, &out));
        }
        if out.len() > MAX_CHUNK_BYTES {
            return Err(SyncError::Protocol);
        }
        Ok(out)
    }

    /// Delete a media blob (§7). `204` also when it was already deleted.
    pub fn delete_blob(&mut self, blob_id: [u8; 16]) -> Result<(), SyncError> {
        let target = format!(
            "/blobs/v1/{}?{}",
            uuid_string(&blob_id),
            self.device_query()
        );
        self.call::<()>("DELETE", &target, None::<&()>, 204)
            .map(|_| ())
    }

    /// Upload, then commit, a whole large-item blob. Every step is
    /// idempotent, so a retry after any failure repeats it safely.
    pub fn upload_blob(&mut self, blob_id: [u8; 16], bytes: &[u8]) -> Result<(), SyncError> {
        let sha = privatale_core::sha256(bytes);
        let count = (bytes.len() as u64).div_ceil(MAX_CHUNK_BYTES as u64);
        self.start_blob(blob_id, Purpose::Item, bytes.len() as u64, count, &sha)?;
        for (n, chunk) in bytes.chunks(MAX_CHUNK_BYTES).enumerate() {
            self.put_chunk(blob_id, n as u64, chunk)?;
        }
        self.commit_blob(blob_id)
    }

    /// Download a blob of exactly `total` bytes (the caller derives it from
    /// trusted local limits and the stream header; nothing is verified here).
    pub fn download_blob(&mut self, blob_id: [u8; 16], total: u64) -> Result<Vec<u8>, SyncError> {
        let count = total.div_ceil(MAX_CHUNK_BYTES as u64);
        let mut out = Vec::new();
        for n in 0..count {
            let chunk = self.get_chunk(blob_id, n)?;
            let expect = (total - n * MAX_CHUNK_BYTES as u64).min(MAX_CHUNK_BYTES as u64);
            if chunk.len() as u64 != expect {
                return Err(SyncError::Protocol);
            }
            out.extend(chunk);
        }
        Ok(out)
    }
}

enum Body<'a> {
    Json(Option<&'a [u8]>),
    Octets(&'a [u8]),
}
pub fn self_revocation_proof(
    amk: &[u8; 32],
    version: u32,
    owner: [u8; 16],
    device: [u8; 16],
) -> Zeroizing<[u8; 32]> {
    let mut info = b"privatale/self-revoke/v1\0".to_vec();
    info.extend(owner);
    info.extend(device);
    info.extend(version.to_le_bytes());
    privatale_core::amk_v1::hkdf_key(amk, None, &info)
}

#[cfg(test)]
mod renewal_tests {
    use super::*;
    struct Session(bool);
    impl SessionProvider for Session {
        fn bearer(&self) -> &str {
            if self.0 { "new" } else { "old" }
        }
        fn refresh(&mut self) -> Result<(), SyncError> {
            assert!(!self.0);
            self.0 = true;
            Ok(())
        }
    }
    struct Script {
        calls: usize,
        reply: Result<u16, SyncError>,
    }
    impl Exchange for Script {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            assert_eq!(method, "POST");
            self.check(target, bearer, body.unwrap())
        }
        fn send_octets(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: &[u8],
        ) -> Result<(u16, Vec<u8>), SyncError> {
            assert_eq!(method, "PUT");
            self.check(target, bearer, body)
        }
    }
    impl Script {
        fn check(
            &mut self,
            target: &str,
            bearer: &str,
            body: &[u8],
        ) -> Result<(u16, Vec<u8>), SyncError> {
            assert_eq!(target, "/same");
            assert_eq!(body, b"{}");
            assert_eq!(bearer, ["old", "new"][self.calls]);
            self.calls += 1;
            self.reply.clone().map(|status| (status, vec![]))
        }
    }
    #[test]
    fn only_authentication_failure_replays_the_same_body_once() {
        for reply in [
            Ok(401),
            Err(SyncError::Unauthenticated),
            Ok(403),
            Err(SyncError::Offline),
        ] {
            for octets in [true, false] {
                let mut client = Client::with_session(
                    Script {
                        calls: 0,
                        reply: reply.clone(),
                    },
                    Session(false),
                    [1; 16],
                    [2; 16],
                );
                let result = if octets {
                    client.request("PUT", "/same", Body::Octets(b"{}"))
                } else {
                    client.request("POST", "/same", Body::Json(Some(b"{}")))
                };
                assert_eq!(result.map(|r| r.0), reply);
                assert_eq!(
                    client.ex.calls,
                    if matches!(reply, Ok(401) | Err(SyncError::Unauthenticated)) {
                        2
                    } else {
                        1
                    }
                );
            }
        }
    }
}
