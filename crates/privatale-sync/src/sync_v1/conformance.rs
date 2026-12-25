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

//! Server conformance scenarios for `docs/protocol/sync-v1.md`. Every server
//! claiming the contract runs these through a [`Harness`]; the reference
//! [`MemoryServer`](super::server::MemoryServer) runs them in CI.
use super::client::*;
use super::server::{MAX_CHECKPOINT_DOCS, MAX_QUOTA};
use super::wire::{
    Envelope, MAX_BLOB_BYTES, MAX_CHUNK_BYTES, MAX_PUSH_ITEMS, b64_encode, parse_uuid, uuid_string,
};
use privatale_core::{
    native_store::{EncryptedItem, large_join, large_parts},
    sync_item_v1::{self, Context, Kind},
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Synthetic AMK; never a real key.
const AMK: [u8; 32] = [0x5a; 32];

/// Out-of-band control a test environment provides (never part of the wire).
pub trait Harness {
    type Ex: Exchange + Send + 'static;
    /// A fresh native session for synthetic owner slot `owner` (0..=15).
    /// Slots 2 and 3 are used by one scenario each, so their logs start empty;
    /// slots 11..=14 belong only to the envelope-limit scenarios.
    fn session(&mut self, owner: u8) -> (Self::Ex, Zeroizing<String>);
    fn advance_days(&mut self, days: u64);
    fn set_quota(&mut self, owner: u8, bytes: u64);
    /// Set the media quota of `owner` (STO-12). Slots 6 and 10 are used only
    /// by the blob quota and media deletion scenarios.
    fn set_media_quota(&mut self, owner: u8, bytes: u64);
    /// Make the next snapshot skip its compaction (simulated crash). Returns
    /// false when the environment cannot inject that fault.
    fn crash_after_next_snapshot_write(&mut self) -> bool;
}

pub fn owner_bytes(owner: u8) -> [u8; 16] {
    [0xa0 + owner; 16]
}

type Outcome = Result<(), String>;

macro_rules! ensure {
    ($c:expr, $($m:tt)+) => {
        if !$c {
            return Err(format!($($m)+));
        }
    };
}

/// Requests a long scenario makes on one session before it starts a fresh one
/// (a server may expire an access token after minutes; a slow store must not
/// turn a long scenario into a `401`).
const SESSION_REQUESTS: usize = 32;

fn device<H: Harness>(h: &mut H, owner: u8) -> Client<H::Ex> {
    let (ex, token) = h.session(owner);
    Client::new(
        ex,
        token,
        crate::uuid().expect("entropy"),
        owner_bytes(owner),
    )
}

#[allow(clippy::too_many_arguments)]
fn sealed(
    owner: [u8; 16],
    device: [u8; 16],
    doc: [u8; 16],
    kind: Kind,
    epoch: u64,
    covers: Option<u64>,
    key_version: u32,
    body: &[u8],
) -> EncryptedItem {
    let context = Context {
        owner_id: owner,
        doc_id: doc,
        item_id: crate::uuid().expect("entropy"),
        device_id: device,
        key_version,
        kind,
        epoch,
        covers_up_to_seq: covers,
    };
    EncryptedItem {
        ciphertext: sync_item_v1::seal(&AMK, &context, body).expect("synthetic seal"),
        context,
    }
}

fn change<E: Exchange>(
    c: &Client<E>,
    owner: u8,
    doc: [u8; 16],
    epoch: u64,
    body: &str,
) -> EncryptedItem {
    sealed(
        owner_bytes(owner),
        c.device(),
        doc,
        Kind::Change,
        epoch,
        None,
        1,
        body.as_bytes(),
    )
}

fn doc_id() -> [u8; 16] {
    crate::uuid().expect("entropy")
}

fn push_one<E: Exchange>(
    c: &mut Client<E>,
    i: &EncryptedItem,
) -> Result<(PushStatus, Option<u64>), String> {
    let (r, _) = c
        .push(std::slice::from_ref(i))
        .map_err(|e| format!("push: {e:?}"))?;
    Ok((r[0].status, r[0].seq))
}

/// Push one `epoch` item with its `baseSeq` (§3).
fn push_epoch<E: Exchange>(
    c: &mut Client<E>,
    i: &EncryptedItem,
    base: u64,
) -> Result<(PushStatus, Option<u64>), String> {
    let (r, _) = c
        .push_based(std::slice::from_ref(i), &[Some(base)])
        .map_err(|e| format!("push: {e:?}"))?;
    Ok((r[0].status, r[0].seq))
}

fn epoch_item<E: Exchange>(
    c: &Client<E>,
    owner: u8,
    doc: [u8; 16],
    epoch: u64,
    body: &[u8],
) -> EncryptedItem {
    sealed(
        owner_bytes(owner),
        c.device(),
        doc,
        Kind::Epoch,
        epoch,
        None,
        1,
        body,
    )
}

fn stored<E: Exchange>(c: &mut Client<E>, i: &EncryptedItem) -> Result<u64, String> {
    match push_one(c, i)? {
        (PushStatus::Stored, Some(s)) => Ok(s),
        other => Err(format!("expected stored, got {other:?}")),
    }
}

fn put<E: Exchange>(
    c: &mut Client<E>,
    owner: u8,
    doc: [u8; 16],
    epoch: u64,
    body: &str,
) -> Result<u64, String> {
    let i = change(c, owner, doc, epoch, body);
    stored(c, &i)
}

fn put_status<E: Exchange>(
    c: &mut Client<E>,
    owner: u8,
    doc: [u8; 16],
    epoch: u64,
    body: &str,
) -> Result<PushStatus, String> {
    let i = change(c, owner, doc, epoch, body);
    Ok(push_one(c, &i)?.0)
}

/// Pull everything after `since`, following pages. Returns (seq, item) pairs and the final cursor.
fn pull_all<E: Exchange>(
    c: &mut Client<E>,
    mut since: u64,
    limit: u32,
) -> Result<(Vec<(u64, EncryptedItem)>, u64), SyncError> {
    let mut out = Vec::new();
    loop {
        let p = c.pull(since, limit)?;
        for d in p.deliveries {
            out.push((d.seq, d.item));
        }
        since = p.next_since;
        if !p.more {
            return Ok((out, since));
        }
    }
}

fn opens(item: &EncryptedItem) -> bool {
    sync_item_v1::open(&AMK, &item.context, &item.ciphertext).is_ok()
}

/// Runs every scenario; returns `(name, outcome)` in order.
pub fn run_all<H: Harness>(h: &mut H) -> Vec<(&'static str, Outcome)> {
    let mut out: Vec<(&'static str, Outcome)> = Vec::new();
    run_each(h, |name, outcome| out.push((name, outcome.clone())));
    out
}

/// Runs every scenario in order and hands each outcome to `report` as soon as
/// it is known, so a remote run keeps the results it already has. A scenario
/// that panics (for example a harness call or an `expect` on an unexpected
/// server answer) is reported as failed and the next scenario still runs.
pub fn run_each<H: Harness>(h: &mut H, mut report: impl FnMut(&'static str, &Outcome)) {
    macro_rules! run {
        ($($name:ident),*) => {$(
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| $name(h)))
                .unwrap_or_else(|_| Err("scenario panicked".to_string()));
            report(stringify!($name), &outcome);
        )*};
    }
    run!(
        roundtrip_preserves_aad_fields,
        account_is_the_session_owner,
        account_format_cas,
        push_is_idempotent_by_item_id,
        backlog_pages_by_limit,
        batch_and_request_limits,
        owner_isolation_and_auth,
        self_revocation_binds_the_session,
        revoked_device_cannot_write,
        snapshot_compacts_after_write,
        concurrent_snapshots_keep_larger_cover,
        expired_cursor_full_sync,
        epoch_deletes_old_history,
        purge_keeps_marker_and_refuses_writes,
        inactivity_and_stale_devices,
        quota_is_all_or_nothing,
        ack_is_monotonic,
        envelopes_and_old_key_versions,
        concurrent_pushes_never_skip,
        blob_upload_commit_and_reference,
        blob_quota_and_expiry,
        device_keys_are_immutable_and_listed,
        concurrent_envelope_puts_are_all_or_nothing,
        checkpoint_pages_hold_every_document,
        covers_bounds_every_document,
        revoked_device_is_refused_everywhere,
        owners_cannot_reach_each_others_keys_or_devices,
        envelope_requests_and_versions,
        pull_cursor_and_query_rules,
        unreferenced_blobs_expire,
        devices_report_their_pushed_seq,
        embeddings_survive_compaction,
        media_blobs_never_expire_and_back_no_item,
        deleting_a_media_blob_is_final,
        blob_purpose_is_part_of_the_upload,
        media_deletes_stay_with_their_owner,
        an_epoch_needs_every_item_seen,
        a_purge_applies_in_any_epoch,
        envelope_set_is_bounded,
        revoked_devices_envelopes_are_retired,
        declared_key_versions_retire_device_envelopes
    );
}

fn roundtrip_preserves_aad_fields<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let doc = doc_id();
    let items = vec![change(&a, 0, doc, 1, "a1"), change(&a, 0, doc, 1, "a2")];
    let (r, head) = a.push(&items).map_err(|e| format!("{e:?}"))?;
    ensure!(
        r.iter().all(|x| x.status == PushStatus::Stored),
        "not stored: {r:?}"
    );
    let s: Vec<u64> = r.iter().map(|x| x.seq.unwrap()).collect();
    ensure!(s[0] < s[1] && s[1] < head, "seq order {s:?} head {head}");
    let (got, cursor) = pull_all(&mut b, 0, 128).map_err(|e| format!("{e:?}"))?;
    ensure!(cursor == head - 1, "cursor {cursor} head {head}");
    let mine: Vec<_> = got
        .iter()
        .filter(|(_, i)| i.context.doc_id == doc)
        .collect();
    ensure!(mine.len() == 2, "pulled {}", mine.len());
    for ((seq, i), orig) in mine.iter().zip(&items) {
        ensure!(i.context.device_id == a.device(), "device id lost");
        ensure!(
            i.ciphertext == orig.ciphertext && opens(i),
            "payload/AAD mismatch at {seq}"
        );
    }
    Ok(())
}

fn account_is_the_session_owner<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let mut c = device(h, 1);
    let (oa, ob, oc) = (
        a.account().map_err(|e| format!("{e:?}"))?,
        b.account().map_err(|e| format!("{e:?}"))?,
        c.account().map_err(|e| format!("{e:?}"))?,
    );
    ensure!(oa == ob, "two sessions of one owner disagree");
    ensure!(oa != oc && oa != [0; 16], "owners not distinct");
    Ok(())
}

fn account_format_cas<H: Harness>(h: &mut H) -> Outcome {
    use super::wire::FormatRecord;
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let mut other = device(h, 1);
    let error = |e: SyncError| format!("{e:?}");
    let start = a.account_format().map_err(error)?;
    ensure!(
        start.record.is_none() && start.revision == 0,
        "legacy floor"
    );
    b.select_stream(Some([3; 16]));
    let first = b.account_format().map_err(error)?;
    let record = FormatRecord {
        key_version: 1,
        ciphertext: b64_encode(&[8; privatale_core::format_v1::RECORD_BYTES]),
    };
    a.compare_set_format(start.revision, record.clone())
        .map_err(error)?;
    ensure!(
        b.compare_set_format(first.revision, record.clone()) == Err(SyncError::Conflict),
        "stale CAS accepted"
    );
    let winner = b.account_format().map_err(error)?;
    ensure!(
        winner.revision == 1 && winner.record == Some(record.clone()),
        "wrong winner"
    );
    ensure!(
        other.account_format().map_err(error)?.record.is_none(),
        "cross-owner format"
    );
    a.revoke(b.device()).map_err(error)?;
    ensure!(
        b.compare_set_format(1, record) == Err(SyncError::DeviceRevoked),
        "revoked writer"
    );
    Ok(())
}

fn push_is_idempotent_by_item_id<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let i = change(&a, 0, doc_id(), 1, "x");
    let first = stored(&mut a, &i)?;
    for _ in 0..2 {
        ensure!(
            push_one(&mut a, &i)? == (PushStatus::Duplicate, Some(first)),
            "not duplicate"
        );
    }
    let mut other = change(&a, 0, i.context.doc_id, 1, "different");
    other.context.item_id = i.context.item_id;
    other.ciphertext = sync_item_v1::seal(&AMK, &other.context, b"different").unwrap();
    let next = change(&a, 0, i.context.doc_id, 1, "after");
    let (r, _) = a.push(&[other, next]).map_err(|e| format!("{e:?}"))?;
    ensure!(
        r[0].status == PushStatus::ItemConflict && r[1].status == PushStatus::NotProcessed,
        "{r:?}"
    );
    let (got, _) = pull_all(&mut a, first - 1, 128).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter()
            .filter(|(_, x)| x.context.item_id == i.context.item_id)
            .count()
            == 1,
        "stored twice"
    );
    Ok(())
}

fn backlog_pages_by_limit<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 1);
    let mut b = device(h, 1);
    let doc = doc_id();
    let (_, start) = pull_all(&mut b, 0, 256).map_err(|e| format!("{e:?}"))?;
    let mut pushed = Vec::new();
    for batch in 0..5 {
        let items: Vec<_> = (0..MAX_PUSH_ITEMS)
            .map(|n| change(&a, 1, doc, 1, &format!("{batch}/{n}")))
            .collect();
        let (r, _) = a.push(&items).map_err(|e| format!("{e:?}"))?;
        pushed.extend(r.iter().map(|x| x.seq.unwrap()));
    }
    let mut since = start;
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let p = b.pull(since, 50).map_err(|e| format!("{e:?}"))?;
        pages += 1;
        ensure!(p.deliveries.len() <= 50, "page too large");
        seen.extend(p.deliveries.iter().map(|d| d.seq));
        since = p.next_since;
        if !p.more {
            break;
        }
    }
    ensure!(pages >= 4, "only {pages} pages");
    ensure!(seen == pushed, "paged set differs");
    Ok(())
}

fn batch_and_request_limits<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let doc = doc_id();
    let items: Vec<_> = (0..=MAX_PUSH_ITEMS)
        .map(|n| change(&a, 0, doc, 1, &n.to_string()))
        .collect();
    ensure!(
        a.push(&items) == Err(SyncError::BatchTooLarge),
        "33 items accepted"
    );
    ensure!(
        a.pull(0, 0).err() == Some(SyncError::InvalidRequest),
        "limit 0 accepted"
    );
    ensure!(
        a.pull(0, 257).err() == Some(SyncError::InvalidRequest),
        "limit 257 accepted"
    );
    let snap = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(0),
        1,
        b"s",
    );
    ensure!(
        a.push(&[snap]) == Err(SyncError::InvalidRequest),
        "snapshot accepted by push"
    );
    Ok(())
}

fn owner_isolation_and_auth<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let secret = change(&a, 0, doc_id(), 1, "owner-0-only");
    stored(&mut a, &secret)?;
    let mut b = device(h, 1);
    let (got, _) = pull_all(&mut b, 0, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter()
            .all(|(_, i)| i.context.item_id != secret.context.item_id),
        "cross-owner read"
    );
    // Reusing owner 0's deviceId under owner 1 is an unrelated device of owner 1.
    let (ex, token) = h.session(1);
    let mut other = Client::new(ex, token, a.device(), owner_bytes(1));
    let (seen, _) = pull_all(&mut other, 0, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        seen.iter()
            .all(|(_, i)| i.context.item_id != secret.context.item_id),
        "device id crossed owners"
    );
    a.pull(0, 1)
        .map_err(|e| format!("original device disturbed: {e:?}"))?;
    let (ex, _) = h.session(0);
    let mut bad = Client::new(
        ex,
        Zeroizing::new("not-a-session".into()),
        crate::uuid().unwrap(),
        owner_bytes(0),
    );
    ensure!(
        bad.pull(0, 10).err() == Some(SyncError::Unauthenticated),
        "bad token accepted"
    );
    // A device bound by one session cannot be used by another session of the same owner.
    let mut c = device(h, 0);
    c.pull(0, 1).map_err(|e| format!("{e:?}"))?;
    let (ex, token) = h.session(0);
    let mut twin = Client::new(ex, token, c.device(), owner_bytes(0));
    ensure!(
        twin.pull(0, 1).err() == Some(SyncError::DeviceMismatch),
        "device shared across sessions"
    );
    Ok(())
}

fn self_revocation_binds_the_session<H: Harness>(h: &mut H) -> Outcome {
    let mut device_a = device(h, 0);
    let mut peer = device(h, 0);
    let id = device_a.device();
    let amk = [37; 32];
    device_a
        .self_revoke(&amk, 1)
        .map_err(|e| format!("self revoke: {e:?}"))?;
    ensure!(
        device_a.enrollment() == Err(SyncError::DeviceRevoked),
        "revoked session enrolled"
    );
    ensure!(
        device_a.devices() == Err(SyncError::DeviceRevoked),
        "revoked session read devices"
    );
    peer.revoke(id)
        .map_err(|e| format!("repeat revoke: {e:?}"))?;
    let list = peer.devices().map_err(|e| format!("{e:?}"))?;
    let row = list
        .iter()
        .find(|d| d.device_id == uuid_string(&id))
        .ok_or("missing device")?;
    let proof = row.self_revocation.as_ref().ok_or("missing proof")?;
    ensure!(
        row.status == "revoked"
            && !row.revoked_by_other
            && proof.key_version == 1
            && proof.proof
                == b64_encode(&*crate::keyring::self_revocation_proof(
                    &amk,
                    1,
                    owner_bytes(0),
                    id
                )),
        "wrong self-revocation receipt"
    );
    Ok(())
}

fn revoked_device_cannot_write<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let doc = doc_id();
    put(&mut a, 0, doc, 1, "before")?;
    b.pull(0, 1).map_err(|e| format!("{e:?}"))?;
    ensure!(
        b.revoke(b.device()) == Err(SyncError::InvalidRequest),
        "self revoke allowed"
    );
    b.revoke(a.device()).map_err(|e| format!("revoke: {e:?}"))?;
    let devices = b.devices().map_err(|e| format!("{e:?}"))?;
    ensure!(
        devices
            .iter()
            .any(|d| d.device_id == uuid_string(&a.device())
                && d.status == "revoked"
                && d.revoked_by_other
                && d.self_revocation.is_none()),
        "ordinary revocation was not identified"
    );
    let (_, head) = pull_all(&mut b, 0, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        a.push(&[change(&a, 0, doc, 1, "after")]) == Err(SyncError::DeviceRevoked),
        "revoked push accepted"
    );
    ensure!(
        a.pull(0, 1).err() == Some(SyncError::DeviceRevoked),
        "revoked pull accepted"
    );
    let (_, head2) = pull_all(&mut b, 0, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(head == head2, "log changed by revoked device");
    let list = b.devices().map_err(|e| format!("{e:?}"))?;
    let a_id = uuid_string(&a.device());
    ensure!(
        list.iter()
            .any(|d| d.device_id == a_id && d.status == "revoked"),
        "not listed revoked"
    );
    Ok(())
}

fn snapshot_compacts_after_write<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let doc = doc_id();
    let mut seqs = Vec::new();
    for n in 0..4 {
        seqs.push(put(&mut a, 0, doc, 1, &format!("c{n}"))?);
    }
    let crash = h.crash_after_next_snapshot_write();
    let s1 = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(seqs[2]),
        1,
        b"snap-1",
    );
    let (sseq, dup) = a.snapshot(&s1).map_err(|e| format!("{e:?}"))?;
    ensure!(!dup && sseq > seqs[3], "snapshot seq {sseq}");
    ensure!(
        a.snapshot(&s1).map_err(|e| format!("{e:?}"))? == (sseq, true),
        "snapshot not idempotent"
    );
    let (got, _) = pull_all(&mut a, seqs[0] - 1, 256).map_err(|e| format!("{e:?}"))?;
    let docs: BTreeSet<u64> = got
        .iter()
        .filter(|(_, i)| i.context.doc_id == doc)
        .map(|(s, _)| *s)
        .collect();
    if crash {
        ensure!(docs.contains(&seqs[0]), "crash lost uncompacted data");
        let s2 = sealed(
            owner_bytes(0),
            a.device(),
            doc,
            Kind::Snapshot,
            1,
            Some(seqs[3]),
            1,
            b"snap-2",
        );
        a.snapshot(&s2).map_err(|e| format!("{e:?}"))?;
    }
    let ck = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    let latest = ck
        .snapshots
        .iter()
        .find(|d| d.item.context.doc_id == doc)
        .ok_or("no snapshot in checkpoint")?;
    let covered = latest.item.context.covers_up_to_seq.unwrap();
    // From `covers` a pull always works: covered changes are gone, the
    // uncovered one is still there.
    let (got, _) = pull_all(&mut a, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    for (s, i) in &got {
        ensure!(
            !(i.context.doc_id == doc && *s <= covered && i.context.kind == Kind::Change),
            "covered change {s} kept"
        );
    }
    if covered < seqs[3] {
        ensure!(
            got.iter()
                .any(|(s, i)| *s == seqs[3] && i.context.kind == Kind::Change),
            "uncovered change {} lost by compaction",
            seqs[3]
        );
    }
    ensure!(opens(&latest.item), "snapshot AAD");
    Ok(())
}

fn concurrent_snapshots_keep_larger_cover<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let doc = doc_id();
    let c1 = put(&mut a, 0, doc, 1, "1")?;
    let c2 = put(&mut b, 0, doc, 1, "2")?;
    let big = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(c2),
        1,
        b"big",
    );
    let small = sealed(
        owner_bytes(0),
        b.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(c1),
        1,
        b"small",
    );
    a.snapshot(&big).map_err(|e| format!("{e:?}"))?;
    b.snapshot(&small).map_err(|e| format!("{e:?}"))?;
    let ck = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    let latest: Vec<_> = ck
        .snapshots
        .iter()
        .filter(|d| d.item.context.doc_id == doc)
        .collect();
    ensure!(
        latest.len() == 1 && latest[0].item.context.item_id == big.context.item_id,
        "latest snapshot wrong"
    );
    Ok(())
}

fn expired_cursor_full_sync<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 2);
    let mut offline = device(h, 2);
    let (_, start) = pull_all(&mut offline, 0, 256).map_err(|e| format!("{e:?}"))?;
    let doc = doc_id();
    let c1 = put(&mut a, 2, doc, 1, "old")?;
    let snap = sealed(
        owner_bytes(2),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(c1),
        1,
        b"compact",
    );
    a.snapshot(&snap).map_err(|e| format!("{e:?}"))?;
    let later = put(&mut a, 2, doc, 1, "after")?;
    let min = match offline.pull(start, 10) {
        Err(SyncError::CursorExpired { min_seq }) => min_seq,
        other => {
            return Err(format!(
                "expected cursor_expired, got {:?}",
                other.map(|p| p.next_since)
            ));
        }
    };
    let ck = offline.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(
        ck.covers == min && ck.covers >= c1,
        "covers {} min {min}",
        ck.covers
    );
    ensure!(
        ck.snapshots
            .iter()
            .any(|d| d.item.context.item_id == snap.context.item_id),
        "snapshot missing"
    );
    let (got, _) = pull_all(&mut offline, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter().any(|(s, _)| *s == later),
        "post-compaction change missing"
    );
    Ok(())
}

fn epoch_deletes_old_history<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    let doc = doc_id();
    let old = put(&mut a, 0, doc, 1, "SECRET")?;
    let epoch = epoch_item(&a, 0, doc, 2, b"shallow");
    let eseq = match push_epoch(&mut a, &epoch, old)? {
        (PushStatus::Stored, Some(s)) => s,
        other => return Err(format!("epoch: {other:?}")),
    };
    let stale = change(&b, 0, doc, 1, "offline-edit");
    ensure!(
        push_one(&mut b, &stale)?.0 == PushStatus::StaleEpoch,
        "old epoch accepted"
    );
    let again = epoch_item(&b, 0, doc, 2, b"dup-epoch");
    ensure!(
        push_epoch(&mut b, &again, eseq)?.0 == PushStatus::StaleEpoch,
        "equal epoch accepted"
    );
    let ahead = change(&b, 0, doc, 3, "ahead");
    ensure!(
        push_one(&mut b, &ahead)?.0 == PushStatus::EpochAhead,
        "epoch ahead accepted"
    );
    put(&mut b, 0, doc, 2, "rebased")?;
    let stale_snap = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(old),
        1,
        b"old-snap",
    );
    ensure!(
        a.snapshot(&stale_snap) == Err(SyncError::StaleEpoch),
        "old-epoch snapshot accepted"
    );
    let ck = b.checkpoint().map_err(|e| format!("{e:?}"))?;
    let (got, _) = pull_all(&mut b, ck.covers.min(old - 1), 256)
        .or_else(|_| pull_all(&mut b, ck.covers, 256))
        .map_err(|e| format!("{e:?}"))?;
    for (s, i) in got.iter().filter(|(_, i)| i.context.doc_id == doc) {
        ensure!(i.context.epoch >= 2, "old-epoch item {s} retained");
    }
    ensure!(got.iter().any(|(s, _)| *s == eseq), "epoch item missing");
    Ok(())
}

fn purge_keeps_marker_and_refuses_writes<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 1);
    let mut b = device(h, 1);
    let doc = doc_id();
    put(&mut a, 1, doc, 1, "to-delete")?;
    let purge = sealed(
        owner_bytes(1),
        a.device(),
        doc,
        Kind::Purge,
        1,
        None,
        1,
        b"",
    );
    let pseq = stored(&mut a, &purge)?;
    ensure!(
        put_status(&mut b, 1, doc, 1, "late")? == PushStatus::DocPurged,
        "write to purged doc"
    );
    let ck = b.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(ck.purged.contains(&doc), "purged doc not listed");
    let (got, _) = pull_all(&mut b, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    for (s, i) in got.iter().filter(|(_, i)| i.context.doc_id == doc) {
        ensure!(
            *s == pseq && i.context.kind == Kind::Purge,
            "purged data {s} retained"
        );
    }
    Ok(())
}

fn inactivity_and_stale_devices<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 3);
    let mut idle = device(h, 3);
    let (_, cursor) = pull_all(&mut idle, 0, 256).map_err(|e| format!("{e:?}"))?;
    h.advance_days(91);
    put(&mut a, 3, doc_id(), 1, "while-idle")?;
    // The first request after the pause is not a pull; the pull still
    // reports the inactivity, once.
    idle.account().map_err(|e| format!("{e:?}"))?;
    ensure!(
        matches!(idle.pull(cursor, 10), Err(SyncError::CursorExpired { .. })),
        "idle cursor not expired"
    );
    let ck = idle.checkpoint().map_err(|e| format!("{e:?}"))?;
    let (_, after) =
        pull_all(&mut idle, ck.covers, 256).map_err(|e| format!("after reset: {e:?}"))?;
    idle.pull(after, 10)
        .map_err(|e| format!("inactivity reported twice: {e:?}"))?;
    let mut gone = device(h, 3);
    gone.pull(0, 1).map_err(|e| format!("{e:?}"))?;
    h.advance_days(181);
    let list = a.devices().map_err(|e| format!("{e:?}"))?;
    let g = list
        .iter()
        .find(|d| d.device_id == uuid_string(&gone.device()))
        .ok_or("device vanished")?;
    ensure!(
        g.stale && g.status == "active",
        "180-day device should be stale but active: {g:?}"
    );
    Ok(())
}

fn quota_is_all_or_nothing<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 1);
    let doc = doc_id();
    let probe = put(&mut a, 1, doc, 1, "probe")?;
    h.set_quota(1, 1);
    let items: Vec<_> = (0..3)
        .map(|n| change(&a, 1, doc, 1, &n.to_string()))
        .collect();
    match a.push(&items) {
        Err(SyncError::QuotaExceeded { quota: 1, .. }) => {}
        other => return Err(format!("expected quota_exceeded, got {other:?}")),
    }
    let (got, _) = pull_all(&mut a, probe, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter()
            .all(|(_, i)| items.iter().all(|x| x.context.item_id != i.context.item_id)),
        "partial write"
    );
    h.set_quota(1, MAX_QUOTA);
    stored(&mut a, &items[0])?;
    Ok(())
}

fn ack_is_monotonic<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let s = put(&mut a, 0, doc_id(), 1, "ack")?;
    a.ack(s).map_err(|e| format!("{e:?}"))?;
    a.ack(s - 1).map_err(|e| format!("lower ack: {e:?}"))?;
    let (_, head) = a
        .push(&[change(&a, 0, doc_id(), 1, "h")])
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        a.ack(head) == Err(SyncError::InvalidRequest),
        "ack at head accepted"
    );
    Ok(())
}

fn envelopes_and_old_key_versions<H: Harness>(h: &mut H) -> Outcome {
    use super::wire::{Envelope, b64_encode};
    let mut a = device(h, 1);
    let mut b = device(h, 1);
    b.pull(0, 1).map_err(|e| format!("{e:?}"))?;
    let env = |id: [u8; 16], to: [u8; 16], kind: &str, v: u32| Envelope {
        envelope_id: uuid_string(&id),
        key_version: v,
        recipient_type: kind.into(),
        recipient_id: uuid_string(&to),
        ciphertext: b64_encode(b"synthetic-envelope"),
    };
    let for_b = env(crate::uuid().unwrap(), b.device(), "device", 2);
    let recovery = env(
        crate::uuid().unwrap(),
        crate::uuid().unwrap(),
        "recovery",
        2,
    );
    let for_a = env(crate::uuid().unwrap(), a.device(), "device", 2);
    a.put_envelopes(vec![for_b.clone(), recovery.clone(), for_a])
        .map_err(|e| format!("{e:?}"))?;
    a.put_envelopes(vec![for_b.clone()])
        .map_err(|e| format!("not idempotent: {e:?}"))?;
    let mut changed = for_b.clone();
    changed.ciphertext = b64_encode(b"other");
    ensure!(
        a.put_envelopes(vec![changed]) == Err(SyncError::Conflict),
        "envelope overwritten"
    );
    let got = b.envelopes(2).map_err(|e| format!("{e:?}"))?;
    let ids: BTreeSet<_> = got.iter().map(|e| e.envelope_id.clone()).collect();
    ensure!(
        ids == BTreeSet::from([for_b.envelope_id, recovery.envelope_id]),
        "envelope visibility {ids:?}"
    );
    let doc = doc_id();
    let v2 = sealed(
        owner_bytes(1),
        a.device(),
        doc,
        Kind::Change,
        1,
        None,
        2,
        b"v2",
    );
    stored(&mut a, &v2)?;
    let v1 = sealed(
        owner_bytes(1),
        b.device(),
        doc,
        Kind::Change,
        1,
        None,
        1,
        b"offline-v1",
    );
    let s = stored(&mut b, &v1)?;
    let (got, _) = pull_all(&mut a, s - 1, 10).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter()
            .any(|(q, i)| *q == s && i.context.key_version == 1 && opens(i)),
        "old key item"
    );
    Ok(())
}

fn concurrent_pushes_never_skip<H: Harness>(h: &mut H) -> Outcome {
    let writers: Vec<_> = (0..3).map(|_| device(h, 0)).collect();
    let mut reader = device(h, 0);
    let (_, start) = pull_all(&mut reader, 0, 256).map_err(|e| format!("{e:?}"))?;
    let doc = doc_id();
    let handles: Vec<_> = writers
        .into_iter()
        .map(|mut w| {
            std::thread::spawn(move || {
                let mut seqs = Vec::new();
                for n in 0..20 {
                    let items: Vec<_> = (0..4)
                        .map(|k| change(&w, 0, doc, 1, &format!("{n}/{k}")))
                        .collect();
                    let (r, _) = w.push(&items).expect("concurrent push");
                    seqs.extend(r.iter().map(|x| x.seq.unwrap()));
                }
                seqs
            })
        })
        .collect();
    let mut seen = Vec::new();
    let mut since = start;
    let mut rounds = 0;
    while handles.iter().any(|t| !t.is_finished()) || rounds == 0 {
        // The reader polls as fast as the server answers; a fresh session
        // (a new device of the same owner) now and then keeps every token's
        // use short. The cursor alone decides what a pull returns.
        if rounds % SESSION_REQUESTS == SESSION_REQUESTS - 1 {
            reader = device(h, 0);
        }
        let p = reader.pull(since, 37).map_err(|e| format!("{e:?}"))?;
        seen.extend(p.deliveries.iter().map(|d| d.seq));
        since = p.next_since;
        rounds += 1;
    }
    let mut all: Vec<u64> = handles
        .into_iter()
        .flat_map(|t| t.join().expect("writer"))
        .collect();
    let (rest, _) = pull_all(&mut reader, since, 256).map_err(|e| format!("{e:?}"))?;
    seen.extend(rest.iter().map(|(s, _)| *s));
    all.sort_unstable();
    ensure!(
        all.windows(2).all(|w| w[0] < w[1]),
        "duplicate seq assigned"
    );
    ensure!(
        seen == all,
        "reader skipped or reordered items ({} of {})",
        seen.len(),
        all.len()
    );
    Ok(())
}

/// Synthetic blob bytes (the server never decrypts them).
fn blob_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31) ^ seed)
        .collect()
}

/// An item that references blob `id` instead of carrying a payload.
fn blob_item<E: Exchange>(
    c: &Client<E>,
    owner: u8,
    doc: [u8; 16],
    kind: Kind,
    covers: Option<u64>,
    blob: [u8; 16],
) -> EncryptedItem {
    let mut item = sealed(
        owner_bytes(owner),
        c.device(),
        doc,
        kind,
        1,
        covers,
        1,
        b"x",
    );
    item.ciphertext = large_join(blob, &[0; 64]);
    item
}

fn blob_upload_commit_and_reference<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 1);
    let mut b = device(h, 1);
    let mut stranger = device(h, 0);
    let doc = doc_id();
    let first = put(&mut a, 1, doc, 1, "inline")?;
    // STO-06: a 3 MiB snapshot goes to a blob (two chunks, the last short).
    let blob = crate::uuid().expect("entropy");
    let bytes = blob_bytes(3 * 1024 * 1024 + MAX_CHUNK_BYTES / 2 + 17, 7);
    let total = bytes.len() as u64;
    let count = total.div_ceil(MAX_CHUNK_BYTES as u64);
    ensure!(count == 2, "fixture spans two chunks");
    let sha = privatale_core::sha256(&bytes);
    a.start_blob(blob, Purpose::Item, total, count, &sha)
        .map_err(|e| format!("start: {e:?}"))?;
    a.start_blob(blob, Purpose::Item, total, count, &sha)
        .map_err(|e| format!("start is not idempotent: {e:?}"))?;
    ensure!(
        a.start_blob(blob, Purpose::Item, total + 1, count, &sha) == Err(SyncError::Conflict),
        "changed manifest accepted"
    );
    ensure!(
        a.start_blob(
            crate::uuid().expect("entropy"),
            Purpose::Item,
            total,
            count + 1,
            &sha
        ) == Err(SyncError::InvalidRequest),
        "wrong chunk count accepted"
    );
    ensure!(
        a.start_blob(
            crate::uuid().expect("entropy"),
            Purpose::Item,
            MAX_BLOB_BYTES + 1,
            1201,
            &sha
        ) == Err(SyncError::BatchTooLarge),
        "5 GB + 1 accepted (STO-12)"
    );
    let (c0, c1) = bytes.split_at(MAX_CHUNK_BYTES);
    ensure!(
        a.put_chunk(blob, 0, &c0[1..]) == Err(SyncError::InvalidRequest),
        "short non-final chunk accepted"
    );
    ensure!(
        a.put_chunk(blob, 2, c1) == Err(SyncError::InvalidRequest),
        "chunk beyond count accepted"
    );
    a.put_chunk(blob, 0, c0)
        .map_err(|e| format!("chunk 0: {e:?}"))?;
    ensure!(
        a.commit_blob(blob) == Err(SyncError::BlobMismatch),
        "commit with a missing chunk"
    );
    let mut bad = c1.to_vec();
    bad[0] ^= 1;
    a.put_chunk(blob, 1, &bad)
        .map_err(|e| format!("chunk 1: {e:?}"))?;
    ensure!(
        a.commit_blob(blob) == Err(SyncError::BlobMismatch),
        "commit with a wrong hash"
    );
    ensure!(
        b.get_chunk(blob, 0) == Err(SyncError::NotFound),
        "uncommitted blob readable"
    );
    let early = blob_item(&a, 1, doc, Kind::Snapshot, Some(first), blob);
    ensure!(
        a.snapshot(&early) == Err(SyncError::BlobMissing),
        "uncommitted blob referenced"
    );
    a.put_chunk(blob, 1, c1)
        .map_err(|e| format!("re-put: {e:?}"))?;
    a.commit_blob(blob).map_err(|e| format!("commit: {e:?}"))?;
    a.commit_blob(blob)
        .map_err(|e| format!("commit is not idempotent: {e:?}"))?;
    a.put_chunk(blob, 1, c1)
        .map_err(|e| format!("identical re-put after commit: {e:?}"))?;
    ensure!(
        a.put_chunk(blob, 1, &bad) == Err(SyncError::Conflict),
        "committed chunk replaced"
    );
    // Owner isolation: another owner neither reads nor references it.
    ensure!(
        stranger.get_chunk(blob, 0) == Err(SyncError::NotFound),
        "blob readable by another owner"
    );
    let theirs = blob_item(&stranger, 0, doc_id(), Kind::Change, None, blob);
    ensure!(
        push_one(&mut stranger, &theirs)?.0 == PushStatus::BlobMissing,
        "another owner referenced the blob"
    );
    let snap = blob_item(&a, 1, doc, Kind::Snapshot, Some(first), blob);
    let (seq, _) = a.snapshot(&snap).map_err(|e| format!("snapshot: {e:?}"))?;
    ensure!(
        a.snapshot(&snap).map_err(|e| format!("{e:?}"))? == (seq, true),
        "blob snapshot retry is not a duplicate"
    );
    let reuse = blob_item(&a, 1, doc, Kind::Snapshot, Some(first), blob);
    ensure!(
        a.snapshot(&reuse) == Err(SyncError::BlobMissing),
        "a blob referenced twice"
    );
    let unknown = blob_item(
        &a,
        1,
        doc,
        Kind::Change,
        None,
        crate::uuid().expect("entropy"),
    );
    let after = change(&a, 1, doc, 1, "after");
    let (r, _) = a
        .push(&[unknown, after])
        .map_err(|e| format!("push: {e:?}"))?;
    ensure!(
        r[0].status == PushStatus::BlobMissing && r[1].status == PushStatus::NotProcessed,
        "unknown blob push {:?}",
        r.iter().map(|x| x.status).collect::<Vec<_>>()
    );
    // Pull returns the reference; the blob downloads byte for byte.
    let (got, _) = pull_all(&mut b, seq - 1, 16).map_err(|e| format!("{e:?}"))?;
    let item = got
        .iter()
        .find(|(q, _)| *q == seq)
        .map(|(_, i)| i)
        .ok_or("blob snapshot not pulled")?;
    ensure!(
        large_parts(&item.ciphertext).is_none() && item.ciphertext == large_join(blob, &[]),
        "pulled item does not carry the blobRef"
    );
    ensure!(
        b.download_blob(blob, total).map_err(|e| format!("{e:?}"))? == bytes,
        "downloaded blob differs"
    );
    let ck = b.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(
        ck.snapshots
            .iter()
            .any(|d| d.seq == seq && d.item.ciphertext == large_join(blob, &[])),
        "checkpoint lacks the blob snapshot"
    );
    // A later snapshot covers the blob snapshot: its blob is deleted too.
    let later = sealed(
        owner_bytes(1),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(seq),
        1,
        b"later",
    );
    a.snapshot(&later).map_err(|e| format!("later: {e:?}"))?;
    ensure!(
        b.get_chunk(blob, 0) == Err(SyncError::NotFound),
        "blob of a compacted item kept"
    );
    Ok(())
}

fn blob_quota_and_expiry<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 6);
    h.set_media_quota(6, 10 << 20);
    let six = (6 << 20) as u64;
    let sha = [1; 32];
    let first = crate::uuid().expect("entropy");
    a.start_blob(first, Purpose::Item, six, 2, &sha)
        .map_err(|e| format!("start: {e:?}"))?;
    match a.start_blob(crate::uuid().expect("entropy"), Purpose::Item, six, 2, &sha) {
        Err(SyncError::QuotaExceeded { used, quota }) => {
            ensure!(
                used == six && quota == 10 << 20,
                "quota body {used}/{quota}"
            )
        }
        other => return Err(format!("over-quota start: {other:?}")),
    }
    a.put_chunk(first, 0, &blob_bytes(MAX_CHUNK_BYTES, 1))
        .map_err(|e| format!("chunk: {e:?}"))?;
    // STO-09: an upload left uncommitted for a day expires and frees quota.
    h.advance_days(2);
    ensure!(
        a.put_chunk(first, 1, &blob_bytes(2 << 20, 1)) == Err(SyncError::NotFound),
        "expired upload still writable"
    );
    ensure!(
        a.commit_blob(first) == Err(SyncError::NotFound),
        "expired upload committable"
    );
    a.start_blob(crate::uuid().expect("entropy"), Purpose::Item, six, 2, &sha)
        .map_err(|e| format!("quota not freed by expiry: {e:?}"))?;
    Ok(())
}

fn device_keys_are_immutable_and_listed<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 1);
    let mut b = device(h, 1);
    b.pull(0, 1).map_err(|e| format!("{e:?}"))?;
    let pk: [u8; 32] = crate::random().expect("entropy");
    let proof: [u8; 32] = crate::random().expect("entropy");
    a.set_device_key(&pk, &proof, 1)
        .map_err(|e| format!("set: {e:?}"))?;
    a.set_device_key(&pk, &proof, 1)
        .map_err(|e| format!("not idempotent: {e:?}"))?;
    ensure!(
        a.set_device_key(&pk, &proof, 2) == Err(SyncError::Conflict),
        "device key replaced"
    );
    ensure!(
        a.set_device_key(&pk, &proof, 0) == Err(SyncError::InvalidRequest),
        "proof version 0 accepted"
    );
    let list = b.devices().map_err(|e| format!("{e:?}"))?;
    let me = |d: [u8; 16]| {
        list.iter()
            .find(|x| x.device_id == uuid_string(&d))
            .cloned()
            .ok_or(format!("device {} not listed", uuid_string(&d)))
    };
    let got = me(a.device())?;
    ensure!(
        got.public_key == Some(b64_encode(&pk))
            && got.key_proof == Some(b64_encode(&proof))
            && got.proof_key_version == Some(1),
        "registered key not listed"
    );
    let other = me(b.device())?;
    ensure!(
        other.public_key.is_none() && other.key_proof.is_none(),
        "unregistered device lists a key"
    );
    Ok(())
}

fn concurrent_envelope_puts_are_all_or_nothing<H: Harness>(h: &mut H) -> Outcome {
    let env = |id: [u8; 16], body: &[u8]| Envelope {
        envelope_id: uuid_string(&id),
        key_version: 9,
        recipient_type: "recovery".into(),
        recipient_id: uuid_string(&id),
        ciphertext: b64_encode(body),
    };
    let mut reader = device(h, 1);
    for round in 0..12 {
        let ids: Vec<[u8; 16]> = (0..3).map(|_| crate::uuid().expect("entropy")).collect();
        let left = vec![env(ids[0], b"x"), env(ids[1], b"left")];
        let right = vec![env(ids[1], b"right"), env(ids[2], b"w")];
        // Both writers are admitted first, then released together.
        let start = std::sync::Arc::new(std::sync::Barrier::new(2));
        let threads: Vec<_> = [left.clone(), right.clone()]
            .into_iter()
            .map(|batch| {
                let mut c = device(h, 1);
                c.account().expect("admitted");
                let start = start.clone();
                std::thread::spawn(move || {
                    start.wait();
                    c.put_envelopes(batch)
                })
            })
            .collect();
        let results: Vec<_> = threads
            .into_iter()
            .map(|t| t.join().expect("writer"))
            .collect();
        let stored: BTreeSet<(String, String)> = reader
            .envelopes(9)
            .map_err(|e| format!("{e:?}"))?
            .into_iter()
            .filter(|e| ids.iter().any(|i| uuid_string(i) == e.envelope_id))
            .map(|e| (e.envelope_id, e.ciphertext))
            .collect();
        let set = |b: &[Envelope]| -> BTreeSet<(String, String)> {
            b.iter()
                .map(|e| (e.envelope_id.clone(), e.ciphertext.clone()))
                .collect()
        };
        let ok = match (&results[0], &results[1]) {
            (Ok(()), Err(SyncError::Conflict)) => stored == set(&left),
            (Err(SyncError::Conflict), Ok(())) => stored == set(&right),
            _ => false,
        };
        ensure!(ok, "round {round}: {results:?} stored {stored:?}");
    }
    Ok(())
}

fn raw<H: Harness>(h: &mut H, owner: u8) -> (H::Ex, Zeroizing<String>, String) {
    let (ex, token) = h.session(owner);
    (ex, token, uuid_string(&crate::uuid().expect("entropy")))
}

fn checkpoint_pages_hold_every_document<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 4);
    let n = MAX_CHECKPOINT_DOCS + 44;
    let docs: Vec<[u8; 16]> = (0..n).map(|_| doc_id()).collect();
    let mut seqs = Vec::new();
    for chunk in docs.chunks(MAX_PUSH_ITEMS) {
        let items: Vec<_> = chunk.iter().map(|d| change(&a, 4, *d, 1, "c")).collect();
        let (r, _) = a.push(&items).map_err(|e| format!("push: {e:?}"))?;
        ensure!(
            r.iter().all(|x| x.status == PushStatus::Stored),
            "not stored: {r:?}"
        );
        seqs.extend(r.iter().map(|x| x.seq.expect("stored")));
    }
    // Hundreds of sequential requests can outlive one access token (a server
    // may expire it after minutes), so every batch of snapshots starts a fresh
    // session, which is a new device of the same owner. What is checked below
    // does not depend on which device wrote a snapshot.
    let pairs: Vec<_> = docs.iter().zip(&seqs).collect();
    for batch in pairs.chunks(SESSION_REQUESTS) {
        a = device(h, 4);
        for (d, s) in batch {
            let snap = sealed(
                owner_bytes(4),
                a.device(),
                **d,
                Kind::Snapshot,
                1,
                Some(**s),
                1,
                b"snap",
            );
            a.snapshot(&snap).map_err(|e| format!("snapshot: {e:?}"))?;
        }
    }
    let gone = docs[7];
    let purge = sealed(
        owner_bytes(4),
        a.device(),
        gone,
        Kind::Purge,
        1,
        None,
        1,
        b"",
    );
    stored(&mut a, &purge)?;
    let ids = |p: &super::wire::CheckpointResponse| -> Vec<String> {
        let mut v: Vec<String> = p
            .snapshots
            .iter()
            .map(|i| i.doc_id.clone())
            .chain(p.purged.iter().cloned())
            .collect();
        v.sort();
        v
    };
    let first = a.checkpoint_page(None).map_err(|e| format!("{e:?}"))?;
    let one = ids(&first);
    ensure!(
        one.len() == MAX_CHECKPOINT_DOCS,
        "first page holds {}",
        one.len()
    );
    let next = first.next_doc.clone().ok_or("a full page has no nextDoc")?;
    ensure!(
        one.last() == Some(&next),
        "nextDoc {next} is not the page's last document"
    );
    let after = parse_uuid(&next).map_err(|_| "nextDoc is not a UUID")?;
    let second = a
        .checkpoint_page(Some(after))
        .map_err(|e| format!("{e:?}"))?;
    let two = ids(&second);
    ensure!(
        second.next_doc.is_none() && two.len() == n - MAX_CHECKPOINT_DOCS,
        "second page: {} documents, nextDoc {:?}",
        two.len(),
        second.next_doc
    );
    ensure!(
        two.first() > one.last(),
        "pages overlap or are out of order"
    );
    ensure!(
        first.covers == second.covers,
        "covers changed between pages"
    );
    let last = *docs.iter().max().expect("documents");
    let empty = a
        .checkpoint_page(Some(last))
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        ids(&empty).is_empty() && empty.next_doc.is_none(),
        "page after the last document is not empty"
    );
    let whole = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(
        whole.snapshots.len() == n - 1 && whole.purged == vec![gone],
        "checkpoint: {} snapshots, purged {:?}",
        whole.snapshots.len(),
        whole.purged
    );
    let (mut ex, token, dev) = raw(h, 4);
    let (status, _) = ex
        .send(
            "GET",
            &format!("/sync/v1/checkpoint?deviceId={dev}&afterDoc=xyz"),
            &token,
            None,
        )
        .map_err(|e| format!("{e:?}"))?;
    ensure!(status == 400, "malformed afterDoc: {status}");
    Ok(())
}

fn covers_bounds_every_document<H: Harness>(h: &mut H) -> Outcome {
    // A retained change of one document bounds `covers` even when another
    // document's compaction removed later numbers: otherwise a full sync from
    // `covers` silently skips it.
    let mut a = device(h, 5);
    let (x, y) = (doc_id(), doc_id());
    let x1 = put(&mut a, 5, x, 1, "x1")?;
    let y1 = put(&mut a, 5, y, 1, "y1")?;
    let snap = sealed(
        owner_bytes(5),
        a.device(),
        y,
        Kind::Snapshot,
        1,
        Some(y1),
        1,
        b"y",
    );
    a.snapshot(&snap).map_err(|e| format!("{e:?}"))?;
    let ck = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(
        ck.covers < x1,
        "covers {} skips the retained change {x1}",
        ck.covers
    );
    let mut fresh = device(h, 5);
    let (got, _) = pull_all(&mut fresh, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter().any(|(s, _)| *s == x1),
        "a full sync from covers misses {x1}"
    );
    ensure!(
        !got.iter().any(|(s, _)| *s == y1),
        "the covered change {y1} was not removed"
    );
    Ok(())
}

fn revoked_device_is_refused_everywhere<H: Harness>(h: &mut H) -> Outcome {
    let mut r = device(h, 0);
    let mut b = device(h, 0);
    let doc = doc_id();
    put(&mut r, 0, doc, 1, "r")?;
    let blob = crate::uuid().expect("entropy");
    r.start_blob(blob, Purpose::Item, 8, 1, &privatale_core::sha256(&[7; 8]))
        .map_err(|e| format!("{e:?}"))?;
    b.revoke(r.device()).map_err(|e| format!("{e:?}"))?;
    let revoked = |name: &str, res: Result<(), SyncError>| -> Outcome {
        ensure!(
            res == Err(SyncError::DeviceRevoked),
            "{name} by a revoked device: {res:?}"
        );
        Ok(())
    };
    let snap = sealed(
        owner_bytes(0),
        r.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(1),
        1,
        b"s",
    );
    revoked("snapshot", r.snapshot(&snap).map(|_| ()))?;
    revoked("checkpoint", r.checkpoint().map(|_| ()))?;
    revoked("account", r.account().map(|_| ()))?;
    revoked("ack", r.ack(1))?;
    revoked("devices", r.devices().map(|_| ()))?;
    revoked("revoke", r.revoke(b.device()))?;
    revoked("device key", r.set_device_key(&[1; 32], &[2; 32], 1))?;
    revoked("envelopes", r.envelopes(1).map(|_| ()))?;
    let env = Envelope {
        envelope_id: uuid_string(&crate::uuid().expect("entropy")),
        key_version: 3,
        recipient_type: "recovery".into(),
        recipient_id: uuid_string(&crate::uuid().expect("entropy")),
        ciphertext: b64_encode(b"x"),
    };
    revoked("envelope put", r.put_envelopes(vec![env]))?;
    revoked(
        "blob start",
        r.start_blob(
            crate::uuid().expect("entropy"),
            Purpose::Item,
            8,
            1,
            &[0; 32],
        ),
    )?;
    revoked("chunk put", r.put_chunk(blob, 0, &[7; 8]))?;
    revoked("blob commit", r.commit_blob(blob))?;
    revoked("chunk get", r.get_chunk(blob, 0).map(|_| ()))?;
    revoked("blob delete", r.delete_blob(blob))?;
    // Admission comes before validation: a malformed request says 403 too.
    revoked(
        "invalid push",
        r.push(std::slice::from_ref(&snap)).map(|_| ()),
    )?;
    let me = uuid_string(&b.device());
    ensure!(
        b.devices()
            .map_err(|e| format!("{e:?}"))?
            .iter()
            .any(|d| d.device_id == me && d.status == "active"),
        "the revoked device revoked another"
    );
    Ok(())
}

fn owners_cannot_reach_each_others_keys_or_devices<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut x = device(h, 1);
    put(&mut a, 0, doc_id(), 1, "a")?;
    let id = uuid_string(&crate::uuid().expect("entropy"));
    let env = |body: &[u8]| Envelope {
        envelope_id: id.clone(),
        key_version: 7,
        recipient_type: "recovery".into(),
        recipient_id: id.clone(),
        ciphertext: b64_encode(body),
    };
    x.put_envelopes(vec![env(b"x")])
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        !a.envelopes(1)
            .map_err(|e| format!("{e:?}"))?
            .iter()
            .any(|e| e.envelope_id == id),
        "another owner's envelope is visible"
    );
    a.put_envelopes(vec![env(b"a")])
        .map_err(|e| format!("same envelope id under another owner: {e:?}"))?;
    let a_id = uuid_string(&a.device());
    ensure!(
        !x.devices()
            .map_err(|e| format!("{e:?}"))?
            .iter()
            .any(|d| d.device_id == a_id),
        "another owner's device is listed"
    );
    ensure!(
        x.revoke(a.device()) == Err(SyncError::NotFound),
        "revoked another owner's device"
    );
    a.pull(0, 1)
        .map_err(|e| format!("device of owner 0 affected: {e:?}"))?;
    Ok(())
}

fn envelope_requests_and_versions<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    ensure!(
        a.put_envelopes(Vec::new()) == Err(SyncError::InvalidRequest),
        "an empty envelope PUT is accepted"
    );
    let env = |v: u32, recipient: &str| Envelope {
        envelope_id: uuid_string(&crate::uuid().expect("entropy")),
        key_version: v,
        recipient_type: "recovery".into(),
        recipient_id: recipient.into(),
        ciphertext: b64_encode(b"e"),
    };
    let recipient = uuid_string(&crate::uuid().expect("entropy"));
    let many: Vec<_> = (0..65).map(|_| env(40, &recipient)).collect();
    ensure!(
        a.put_envelopes(many) == Err(SyncError::BatchTooLarge),
        "65 envelopes in one PUT accepted"
    );
    a.put_envelopes(vec![
        env(43, &recipient),
        env(41, &recipient),
        env(42, &recipient),
    ])
    .map_err(|e| format!("{e:?}"))?;
    let mut initial = env(1, &recipient);
    initial.envelope_id = recipient.clone();
    let mut frame = [0u8; 300];
    frame[..4].copy_from_slice(b"PTR1");
    initial.ciphertext = b64_encode(&frame);
    ensure!(
        a.put_envelopes(vec![initial]) == Err(SyncError::Conflict),
        "an occupied vault accepted a new initial recovery envelope"
    );
    let got: Vec<u32> = a
        .envelopes(42)
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .filter(|e| e.recipient_id == recipient)
        .map(|e| e.key_version)
        .collect();
    ensure!(got == [42, 43], "minKeyVersion 42 returned {got:?}");
    let all: Vec<u32> = a
        .envelopes(1)
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .map(|e| e.key_version)
        .collect();
    ensure!(
        all.windows(2).all(|w| w[0] <= w[1]),
        "envelopes not in ascending keyVersion"
    );
    Ok(())
}

fn pull_cursor_and_query_rules<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let (_, head) = a
        .push(&[change(&a, 0, doc_id(), 1, "q")])
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        a.pull(head, 1).err() == Some(SyncError::CursorAhead),
        "a cursor at headSeq is not cursor_ahead"
    );
    ensure!(
        a.pull(head + 5, 1).err() == Some(SyncError::CursorAhead),
        "a cursor past headSeq is not cursor_ahead"
    );
    a.pull(head - 1, 1)
        .map_err(|e| format!("cursor at the last item: {e:?}"))?;
    let (mut ex, token, dev) = raw(h, 0);
    for q in [
        "since=07",
        "since=+7",
        "since=-1",
        "since=7&limit=010",
        "since=",
        "since=1e3",
    ] {
        let (status, _) = ex
            .send(
                "GET",
                &format!("/sync/v1/pull?deviceId={dev}&{q}"),
                &token,
                None,
            )
            .map_err(|e| format!("{e:?}"))?;
        ensure!(status == 400, "pull with {q}: {status}");
    }
    let (status, _) = ex
        .send(
            "GET",
            &format!("/sync/v1/pull?deviceId={dev}&since=0"),
            &token,
            None,
        )
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        status == 200 || status == 410,
        "pull with since=0: {status}"
    );
    Ok(())
}

fn unreferenced_blobs_expire<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 7);
    a.account().map_err(|e| format!("{e:?}"))?;
    h.set_media_quota(7, 3 * MAX_CHUNK_BYTES as u64);
    let body = vec![9u8; 2 * MAX_CHUNK_BYTES];
    let (orphan, kept) = (
        crate::uuid().expect("entropy"),
        crate::uuid().expect("entropy"),
    );
    a.upload_blob(orphan, &body).map_err(|e| format!("{e:?}"))?;
    ensure!(
        matches!(
            a.start_blob(
                kept,
                Purpose::Item,
                body.len() as u64,
                2,
                &privatale_core::sha256(&body)
            ),
            Err(SyncError::QuotaExceeded { .. })
        ),
        "the committed blob does not count toward the media quota"
    );
    h.advance_days(2);
    ensure!(
        a.get_chunk(orphan, 0) == Err(SyncError::NotFound),
        "an unreferenced committed blob outlived 24 hours"
    );
    // Freed: a new blob fits, and once referenced it is kept.
    let small = vec![3u8; 1000];
    a.upload_blob(kept, &small).map_err(|e| format!("{e:?}"))?;
    let mut item = change(&a, 7, doc_id(), 1, "x");
    item.ciphertext = large_join(kept, &small);
    stored(&mut a, &item)?;
    h.advance_days(2);
    ensure!(
        a.get_chunk(kept, 0).map_err(|e| format!("{e:?}"))? == small,
        "a referenced blob expired"
    );
    Ok(())
}

fn devices_report_their_pushed_seq<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut b = device(h, 0);
    b.account().map_err(|e| format!("{e:?}"))?;
    let doc = doc_id();
    put(&mut a, 0, doc, 1, "p1")?;
    let last = put(&mut a, 0, doc, 1, "p2")?;
    let pushed = |c: &mut Client<H::Ex>, who: [u8; 16]| -> Result<u64, String> {
        c.devices()
            .map_err(|e| format!("{e:?}"))?
            .into_iter()
            .find(|d| d.device_id == uuid_string(&who))
            .map(|d| d.pushed_seq)
            .ok_or_else(|| "device not listed".to_string())
    };
    ensure!(
        pushed(&mut b, a.device())? == last,
        "pushedSeq after pushes"
    );
    ensure!(
        pushed(&mut a, b.device())? == 0,
        "pushedSeq of a device that sent nothing"
    );
    let snap = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(last),
        1,
        b"s",
    );
    let (seq, _) = a.snapshot(&snap).map_err(|e| format!("{e:?}"))?;
    ensure!(
        pushed(&mut b, a.device())? == seq,
        "pushedSeq counts snapshots"
    );
    Ok(())
}

fn embeddings_survive_compaction<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let doc = doc_id();
    let c1 = put(&mut a, 0, doc, 1, "e1")?;
    let emb = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Embedding,
        1,
        None,
        1,
        b"vector",
    );
    let e = stored(&mut a, &emb)?;
    let snap = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Snapshot,
        1,
        Some(e),
        1,
        b"s",
    );
    a.snapshot(&snap).map_err(|e| format!("{e:?}"))?;
    let ck = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    let (got, _) = pull_all(&mut a, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter().any(|(s, _)| *s == e),
        "the embedding {e} was compacted away"
    );
    ensure!(
        !got.iter().any(|(s, _)| *s == c1),
        "the covered change {c1} was kept"
    );
    Ok(())
}

/// Upload and commit a media blob (§7) of `bytes`.
fn upload_media<E: Exchange>(c: &mut Client<E>, blob: [u8; 16], bytes: &[u8]) -> Outcome {
    let count = (bytes.len() as u64).div_ceil(MAX_CHUNK_BYTES as u64);
    c.start_blob(
        blob,
        Purpose::Media,
        bytes.len() as u64,
        count,
        &privatale_core::sha256(bytes),
    )
    .map_err(|e| format!("media start: {e:?}"))?;
    for (n, chunk) in bytes.chunks(MAX_CHUNK_BYTES).enumerate() {
        c.put_chunk(blob, n as u64, chunk)
            .map_err(|e| format!("media chunk {n}: {e:?}"))?;
    }
    c.commit_blob(blob)
        .map_err(|e| format!("media commit: {e:?}"))
}

/// CONF-12: nothing references a media blob, so the unreferenced sweep never
/// takes it; and it cannot stand in for a large item.
fn media_blobs_never_expire_and_back_no_item<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let (media, item_blob) = (
        crate::uuid().expect("entropy"),
        crate::uuid().expect("entropy"),
    );
    let bytes = blob_bytes(5000, 3);
    upload_media(&mut a, media, &bytes)?;
    a.upload_blob(item_blob, &bytes[..100])
        .map_err(|e| format!("item blob: {e:?}"))?;
    h.advance_days(2);
    ensure!(
        a.get_chunk(media, 0).map_err(|e| format!("{e:?}"))? == bytes,
        "a committed media blob expired or changed"
    );
    ensure!(
        a.get_chunk(item_blob, 0) == Err(SyncError::NotFound),
        "an unreferenced item blob outlived 24 hours"
    );
    let doc = doc_id();
    let change = blob_item(&a, 0, doc, Kind::Change, None, media);
    let (r, _) = a
        .push(std::slice::from_ref(&change))
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        r[0].status == PushStatus::BlobMissing,
        "a media blob backed a change: {:?}",
        r[0].status
    );
    let first = put(&mut a, 0, doc, 1, "m")?;
    let snap = blob_item(&a, 0, doc, Kind::Snapshot, Some(first), media);
    ensure!(
        a.snapshot(&snap) == Err(SyncError::BlobMissing),
        "a media blob backed a snapshot"
    );
    ensure!(
        a.get_chunk(media, 0).map_err(|e| format!("{e:?}"))? == bytes,
        "a refused reference consumed the media blob"
    );
    Ok(())
}

/// CONF-12/STO-12: a deleted media blob frees the quota and stays deleted.
fn deleting_a_media_blob_is_final<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 10);
    a.account().map_err(|e| format!("{e:?}"))?;
    h.set_media_quota(10, 3 * MAX_CHUNK_BYTES as u64);
    let two = blob_bytes(2 * MAX_CHUNK_BYTES, 4);
    let sha = privatale_core::sha256(&two);
    let (first, second) = (
        crate::uuid().expect("entropy"),
        crate::uuid().expect("entropy"),
    );
    upload_media(&mut a, first, &two)?;
    ensure!(
        matches!(
            a.start_blob(second, Purpose::Media, two.len() as u64, 2, &sha),
            Err(SyncError::QuotaExceeded { .. })
        ),
        "the committed media blob does not count toward the quota"
    );
    a.delete_blob(first).map_err(|e| format!("delete: {e:?}"))?;
    a.delete_blob(first)
        .map_err(|e| format!("repeated delete: {e:?}"))?;
    a.start_blob(second, Purpose::Media, two.len() as u64, 2, &sha)
        .map_err(|e| format!("the delete freed no quota: {e:?}"))?;
    ensure!(
        a.get_chunk(first, 0) == Err(SyncError::BlobDeleted),
        "a deleted blob is readable or not marked deleted"
    );
    ensure!(
        a.put_chunk(first, 0, &two[..MAX_CHUNK_BYTES]) == Err(SyncError::BlobDeleted),
        "a deleted blob takes chunks"
    );
    ensure!(
        a.commit_blob(first) == Err(SyncError::BlobDeleted),
        "a deleted blob can be committed"
    );
    ensure!(
        a.start_blob(first, Purpose::Media, two.len() as u64, 2, &sha)
            == Err(SyncError::BlobDeleted),
        "a deleted blob can be started again"
    );
    // An upload in progress is deleted the same way.
    a.put_chunk(second, 0, &two[..MAX_CHUNK_BYTES])
        .map_err(|e| format!("{e:?}"))?;
    a.delete_blob(second)
        .map_err(|e| format!("delete while uploading: {e:?}"))?;
    ensure!(
        a.put_chunk(second, 1, &two[MAX_CHUNK_BYTES..]) == Err(SyncError::BlobDeleted),
        "a deleted upload takes chunks"
    );
    ensure!(
        a.delete_blob(crate::uuid().expect("entropy")) == Err(SyncError::NotFound),
        "an unknown blob was deleted"
    );
    // Item blobs go only with their item.
    let item_blob = crate::uuid().expect("entropy");
    let small = blob_bytes(300, 5);
    a.upload_blob(item_blob, &small)
        .map_err(|e| format!("{e:?}"))?;
    ensure!(
        a.delete_blob(item_blob) == Err(SyncError::NotFound),
        "an item blob was deleted directly"
    );
    ensure!(
        a.get_chunk(item_blob, 0).map_err(|e| format!("{e:?}"))? == small,
        "a refused delete changed the item blob"
    );
    Ok(())
}

/// §7: `purpose` is required, closed, and part of the upload's identity.
fn blob_purpose_is_part_of_the_upload<H: Harness>(h: &mut H) -> Outcome {
    let (mut ex, token, dev) = raw(h, 0);
    let blob = uuid_string(&crate::uuid().expect("entropy"));
    let sha = b64_encode(&privatale_core::sha256(&[1; 8]));
    for (name, purpose) in [("missing", None), ("unknown", Some("photo"))] {
        let mut body = serde_json::json!({
            "deviceId": dev, "blobId": blob, "totalSize": 8, "chunkCount": 1,
            "ciphertextSha256": sha,
        });
        if let Some(p) = purpose {
            body["purpose"] = p.into();
        }
        let (status, _) = ex
            .send(
                "POST",
                "/blobs/v1",
                &token,
                Some(&serde_json::to_vec(&body).expect("json")),
            )
            .map_err(|e| format!("{e:?}"))?;
        ensure!(status == 400, "{name} purpose: {status}");
    }
    let mut a = device(h, 0);
    let id = crate::uuid().expect("entropy");
    let sha = privatale_core::sha256(&[1; 8]);
    a.start_blob(id, Purpose::Media, 8, 1, &sha)
        .map_err(|e| format!("{e:?}"))?;
    a.start_blob(id, Purpose::Media, 8, 1, &sha)
        .map_err(|e| format!("same values: {e:?}"))?;
    ensure!(
        a.start_blob(id, Purpose::Item, 8, 1, &sha) == Err(SyncError::Conflict),
        "the same blob id changed its purpose"
    );
    Ok(())
}

/// Owner isolation and admission for DELETE.
fn media_deletes_stay_with_their_owner<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 0);
    let mut r = device(h, 0);
    let mut x = device(h, 1);
    let blob = crate::uuid().expect("entropy");
    let bytes = blob_bytes(700, 6);
    upload_media(&mut a, blob, &bytes)?;
    ensure!(
        x.delete_blob(blob) == Err(SyncError::NotFound),
        "another owner deleted the blob"
    );
    r.account().map_err(|e| format!("{e:?}"))?;
    a.revoke(r.device()).map_err(|e| format!("{e:?}"))?;
    ensure!(
        r.delete_blob(blob) == Err(SyncError::DeviceRevoked),
        "a revoked device deleted the blob"
    );
    ensure!(
        a.get_chunk(blob, 0).map_err(|e| format!("{e:?}"))? == bytes,
        "a refused delete removed the blob"
    );
    Ok(())
}

/// CONF-08 (§3, §5.1): an epoch is stored only when its device had seen every
/// retained item of the document, its own included; `baseSeq` is validated
/// and is no part of the item.
fn an_epoch_needs_every_item_seen<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 2);
    let mut b = device(h, 2);
    let doc = doc_id();
    let first = put(&mut a, 2, doc, 1, "base")?;
    let unseen = put(&mut b, 2, doc, 1, "B-STORED-EDIT")?;
    let e = epoch_item(&a, 2, doc, 2, b"forgotten without B's edit");
    ensure!(
        push_epoch(&mut a, &e, first)?.0 == PushStatus::StaleBase,
        "an epoch removed an item its device had not seen"
    );
    // Nothing moved: the old epoch still takes changes and keeps B's item.
    put(&mut b, 2, doc, 1, "still epoch 1")?;
    let (got, _) = pull_all(&mut a, first, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter().any(|(s, _)| *s == unseen),
        "the unseen item was removed"
    );
    let mine = put(&mut a, 2, doc, 1, "own, not pulled back yet")?;
    ensure!(
        push_epoch(&mut a, &e, mine - 1)?.0 == PushStatus::StaleBase,
        "the device's own unseen item was removed"
    );
    // The refused item left nothing behind: with a current base it is stored,
    // and a retry with any base is a duplicate.
    let eseq = match push_epoch(&mut a, &e, mine)? {
        (PushStatus::Stored, Some(s)) => s,
        other => return Err(format!("epoch with a current base: {other:?}")),
    };
    ensure!(
        push_epoch(&mut a, &e, first)? == (PushStatus::Duplicate, Some(eseq)),
        "a retry with another baseSeq is not a duplicate"
    );
    // Items of other documents never hold an epoch back.
    let other = doc_id();
    let o1 = put(&mut a, 2, other, 1, "x")?;
    put(&mut b, 2, doc_id(), 1, "elsewhere")?;
    let oe = epoch_item(&a, 2, other, 2, b"y");
    ensure!(
        push_epoch(&mut a, &oe, o1)?.0 == PushStatus::Stored,
        "another document's item held the epoch back"
    );
    // baseSeq: required for an epoch, refused on any other item and at or
    // above the head; a refused request writes nothing.
    let third = doc_id();
    let (r, head) = a
        .push(&[change(&a, 2, third, 1, "t")])
        .map_err(|e| format!("{e:?}"))?;
    ensure!(r[0].status == PushStatus::Stored, "setup: {:?}", r[0]);
    let te = epoch_item(&a, 2, third, 2, b"t2");
    let tc = change(&a, 2, third, 1, "t3");
    for (name, item, base) in [
        ("an epoch without baseSeq", &te, None),
        ("a change with baseSeq", &tc, Some(head - 1)),
        ("a baseSeq at the head", &te, Some(head)),
    ] {
        ensure!(
            a.push_based(std::slice::from_ref(item), &[base]) == Err(SyncError::InvalidRequest),
            "{name} accepted"
        );
    }
    let (got, _) = pull_all(&mut a, head - 1, 256).map_err(|e| format!("{e:?}"))?;
    ensure!(
        got.iter().all(|(_, i)| i.context.doc_id != third),
        "a refused request wrote an item"
    );
    Ok(())
}

/// CONF-06 (§5.1): a purge marker applies in whatever epoch the document is;
/// only an already purged document refuses it.
fn a_purge_applies_in_any_epoch<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 2);
    let mut b = device(h, 2);
    let doc = doc_id();
    let s = put(&mut a, 2, doc, 1, "record")?;
    let e = epoch_item(&a, 2, doc, 2, b"forgotten");
    ensure!(
        push_epoch(&mut a, &e, s)?.0 == PushStatus::Stored,
        "setup epoch"
    );
    // B purges from the epoch it last saw, before it pulled A's epoch.
    let purge = sealed(
        owner_bytes(2),
        b.device(),
        doc,
        Kind::Purge,
        1,
        None,
        1,
        b"",
    );
    let pseq = match push_one(&mut b, &purge)? {
        (PushStatus::Stored, Some(s)) => s,
        other => return Err(format!("a purge from an older epoch: {other:?}")),
    };
    let second = sealed(
        owner_bytes(2),
        a.device(),
        doc,
        Kind::Purge,
        2,
        None,
        1,
        b"",
    );
    ensure!(
        push_one(&mut a, &second)?.0 == PushStatus::DocPurged,
        "a second purge marker was stored"
    );
    let ck = a.checkpoint().map_err(|e| format!("{e:?}"))?;
    ensure!(ck.purged.contains(&doc), "purged doc not listed");
    let (got, _) = pull_all(&mut a, ck.covers, 256).map_err(|e| format!("{e:?}"))?;
    for (seq, _) in got.iter().filter(|(_, i)| i.context.doc_id == doc) {
        ensure!(*seq == pseq, "purged data {seq} retained");
    }
    // A marker with a newer epoch than the document's is a purge as well.
    let other = doc_id();
    put(&mut a, 2, other, 1, "x")?;
    let ahead = sealed(
        owner_bytes(2),
        a.device(),
        other,
        Kind::Purge,
        3,
        None,
        1,
        b"",
    );
    ensure!(
        push_one(&mut a, &ahead)?.0 == PushStatus::Stored,
        "a purge marker ahead of the document's epoch"
    );
    Ok(())
}

fn limit_envelope(version: u32, kind: &str, recipient: &str, len: usize) -> super::wire::Envelope {
    super::wire::Envelope {
        envelope_id: uuid_string(&crate::uuid().expect("entropy")),
        key_version: version,
        recipient_type: kind.into(),
        recipient_id: recipient.into(),
        ciphertext: super::wire::b64_encode(&vec![7u8; len]),
    }
}

/// Store `all` in requests of at most 64 envelopes (§6).
fn put_all<E: Exchange>(c: &mut Client<E>, all: &[super::wire::Envelope]) -> Outcome {
    for chunk in all.chunks(64) {
        c.put_envelopes(chunk.to_vec())
            .map_err(|e| format!("filling: {e:?}"))?;
    }
    Ok(())
}

/// §6, §8: an owner stores at most 2000 envelopes and 1,250,000 decoded
/// ciphertext bytes. Over a limit nothing in the request is stored
/// (`413 envelope_limit`); replaying stored envelopes still succeeds.
fn envelope_set_is_bounded<H: Harness>(h: &mut H) -> Outcome {
    // The byte limit binds first for large ciphertexts: 305 × 4096 fit.
    let mut a = device(h, 11);
    let recipient = uuid_string(&crate::uuid().expect("entropy"));
    let heavy: Vec<_> = (0..305)
        .map(|_| limit_envelope(2, "recovery", &recipient, 4096))
        .collect();
    put_all(&mut a, &heavy)?;
    ensure!(
        a.put_envelopes(vec![limit_envelope(2, "recovery", &recipient, 4096)])
            == Err(SyncError::EnvelopeLimit),
        "byte limit not enforced"
    );
    ensure!(
        a.put_envelopes(vec![
            heavy[0].clone(),
            limit_envelope(2, "recovery", &recipient, 900)
        ]) == Err(SyncError::EnvelopeLimit),
        "a request over the limit partially stored"
    );
    a.put_envelopes(heavy[..64].to_vec())
        .map_err(|e| format!("replay at the limit: {e:?}"))?;
    let stored = a.envelopes(1).map_err(|e| format!("{e:?}"))?.len();
    ensure!(stored == 305, "{stored} stored at the byte limit");
    ensure!(
        a.put_envelopes(vec![limit_envelope(2, "recovery", &recipient, 4097)])
            == Err(SyncError::InvalidRequest),
        "a ciphertext above 4096 bytes accepted"
    );
    // The count limit: 2000 small envelopes fit, the next does not.
    let mut b = device(h, 12);
    let small: Vec<_> = (0..2000)
        .map(|_| limit_envelope(2, "recovery", &recipient, 1))
        .collect();
    put_all(&mut b, &small)?;
    ensure!(
        b.put_envelopes(vec![limit_envelope(2, "recovery", &recipient, 1)])
            == Err(SyncError::EnvelopeLimit),
        "count limit not enforced"
    );
    b.put_envelopes(small[1936..].to_vec())
        .map_err(|e| format!("replay at the count limit: {e:?}"))?;
    Ok(())
}

/// §6.2 / KEY-07: envelopes for a revoked device are retired, and a device
/// envelope for a recipient that is not an active device is not stored, so
/// rotations after removing devices do not run into the limit.
fn revoked_devices_envelopes_are_retired<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 13);
    let mut x = device(h, 13);
    a.account().map_err(|e| format!("{e:?}"))?;
    x.account().map_err(|e| format!("{e:?}"))?;
    let to_x = uuid_string(&x.device());
    let full: Vec<_> = (1..=2000)
        .map(|v| limit_envelope(v, "device", &to_x, 1))
        .collect();
    put_all(&mut a, &full)?;
    let recovery = uuid_string(&crate::uuid().expect("entropy"));
    ensure!(
        a.put_envelopes(vec![limit_envelope(2, "recovery", &recovery, 1)])
            == Err(SyncError::EnvelopeLimit),
        "the limit was not reached"
    );
    let nobody = uuid_string(&crate::uuid().expect("entropy"));
    a.put_envelopes(vec![limit_envelope(1, "device", &nobody, 1)])
        .map_err(|e| format!("an envelope for no active device is counted: {e:?}"))?;
    a.revoke(x.device()).map_err(|e| format!("{e:?}"))?;
    // A fresh session (another device of the same owner) for the second fill,
    // so no token serves the whole scenario.
    a = device(h, 13);
    a.account().map_err(|e| format!("{e:?}"))?;
    a.put_envelopes(vec![limit_envelope(2, "recovery", &recovery, 1)])
        .map_err(|e| format!("a revoked device's envelopes still count: {e:?}"))?;
    let more: Vec<_> = (0..1998)
        .map(|_| limit_envelope(2, "recovery", &recovery, 1))
        .collect();
    put_all(&mut a, &more)?;
    Ok(())
}

/// §6.2: `POST /keys/v1/held` with `keyVersion = k` declares that the device
/// durably holds every version up to `k`; its device envelopes up to `k` are
/// retired then (their ids forgotten). Fetching declares nothing, and one
/// device's declaration retires nothing of another device.
fn declared_key_versions_retire_device_envelopes<H: Harness>(h: &mut H) -> Outcome {
    let mut a = device(h, 14);
    let mut b = device(h, 14);
    let mut c = device(h, 14);
    b.account().map_err(|e| format!("{e:?}"))?;
    c.account().map_err(|e| format!("{e:?}"))?;
    let to_b = uuid_string(&b.device());
    let to_c = uuid_string(&c.device());
    let for_b: Vec<_> = (1..=1000)
        .map(|v| limit_envelope(v, "device", &to_b, 1))
        .collect();
    let for_c: Vec<_> = (1..=1000)
        .map(|v| limit_envelope(v, "device", &to_c, 1))
        .collect();
    put_all(&mut a, &for_b)?;
    put_all(&mut a, &for_c)?;
    let recovery = uuid_string(&crate::uuid().expect("entropy"));
    let more = || limit_envelope(2, "recovery", &recovery, 1);
    ensure!(
        a.put_envelopes(vec![more()]) == Err(SyncError::EnvelopeLimit),
        "the limit was not reached"
    );
    let page = b.envelopes(601).map_err(|e| format!("{e:?}"))?;
    ensure!(page.len() == 400, "fetched {}", page.len());
    ensure!(
        a.put_envelopes(vec![more()]) == Err(SyncError::EnvelopeLimit),
        "a fetch retired envelopes"
    );
    b.declare_held(600).map_err(|e| format!("{e:?}"))?;
    b.declare_held(5)
        .map_err(|e| format!("lower declaration: {e:?}"))?;
    ensure!(
        b.declare_held(0) == Err(SyncError::InvalidRequest),
        "keyVersion 0 declared"
    );
    let room: Vec<_> = (0..600).map(|_| more()).collect();
    put_all(&mut a, &room)?;
    ensure!(
        a.put_envelopes(vec![more()]) == Err(SyncError::EnvelopeLimit),
        "more than b's declared envelopes were retired"
    );
    // Above version 2 only device envelopes are listed.
    let left: Vec<u32> = b
        .envelopes(3)
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .filter(|e| e.recipient_type == "device")
        .map(|e| e.key_version)
        .collect();
    ensure!(
        left.len() == 400 && left.first() == Some(&601),
        "b keeps {} from {:?}",
        left.len(),
        left.first()
    );
    let c_left = c
        .envelopes(3)
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .filter(|e| e.recipient_type == "device")
        .count();
    ensure!(c_left == 998, "c's envelopes retired: {c_left} left");
    // A retired id is forgotten: storing it again with other content is no conflict.
    let mut reused = for_b[0].clone();
    reused.ciphertext = super::wire::b64_encode(b"other");
    a.put_envelopes(vec![reused])
        .map_err(|e| format!("a retired id still conflicts: {e:?}"))?;
    Ok(())
}

#[cfg(test)]
mod takeover_tests {
    use super::*;
    use crate::sync_v1::server::{MemoryServer, REFERENCE_ORIGIN};
    use std::sync::{Arc, Mutex};
    const NOW: u64 = 1_767_225_600;
    const CONFIRM: &str = "/devices/v1/takeover/confirm";
    // Hold a valid proof so two sessions can race without relying on scheduling.
    #[derive(Clone)]
    struct Hold(Shared, Arc<Mutex<Vec<u8>>>);
    impl Exchange for Hold {
        fn send(
            &mut self,
            method: &str,
            target: &str,
            bearer: &str,
            body: Option<&[u8]>,
        ) -> Result<(u16, Vec<u8>), SyncError> {
            if target == CONFIRM {
                *self.1.lock().unwrap() = body.unwrap().to_vec();
                return Err(SyncError::Transient);
            }
            self.0.send(method, target, bearer, body)
        }
    }
    #[test]
    fn binding_proof_expiry_consumption_and_race() {
        let owner = [1; 16];
        let device = [2; 16];
        let sk = [3; 32];
        let server = Shared(Arc::new(Mutex::new(MemoryServer::new())));
        let issue = |token: &str, id| {
            server.0.lock().unwrap().issue_session(id, token);
            Zeroizing::new(token.to_owned())
        };
        let mut old = Client::new(server.clone(), issue("old", owner), device, owner);
        crate::keyring::register(&mut old, owner, &sk, &AMK, 1).unwrap();
        let binding = old.registered_binding().unwrap().unwrap();
        let mut new = Client::new(server.clone(), issue("new", owner), device, owner);
        let mut foreign = Client::new(server.clone(), issue("foreign", [4; 16]), device, [4; 16]);
        assert!(matches!(
            new.takeover(binding, &sk, REFERENCE_ORIGIN, NOW),
            Err(SyncError::DeviceMismatch)
        ));
        server.0.lock().unwrap().revoke_session("old");
        assert!(matches!(
            foreign.takeover(binding, &sk, REFERENCE_ORIGIN, NOW),
            Err(SyncError::DeviceMismatch)
        ));
        assert!(
            new.takeover(binding, &[8; 32], REFERENCE_ORIGIN, NOW)
                .is_err()
        );
        let hold = |token: &str, time| {
            let saved = Arc::new(Mutex::new(Vec::new()));
            let mut c = Client::new(
                Hold(server.clone(), saved.clone()),
                Zeroizing::new(token.into()),
                device,
                owner,
            );
            assert!(c.takeover(binding, &sk, REFERENCE_ORIGIN, time).is_err());
            let body = saved.lock().unwrap().clone();
            assert!(!body.is_empty());
            body
        };
        let submit = |token: &str, b: &[u8]| {
            server
                .0
                .lock()
                .unwrap()
                .handle("POST", CONFIRM, Some(token), b)
                .status
        };
        let bad = hold("new", NOW);
        let mut value: serde_json::Value = serde_json::from_slice(&bad).unwrap();
        value["proof"] = serde_json::Value::String("A".repeat(43));
        assert_eq!(submit("new", &serde_json::to_vec(&value).unwrap()), 403);
        assert_eq!(submit("new", &bad), 403);
        let stale = hold("new", NOW);
        server.0.lock().unwrap().advance(120);
        assert_eq!(submit("new", &stale), 403);
        let _token = issue("rival", owner);
        let superseded = hold("new", NOW + 120);
        let first = hold("new", NOW + 120);
        let second = hold("rival", NOW + 120);
        assert_eq!(submit("new", &superseded), 403);
        assert_eq!(submit("rival", &first), 403);
        assert_eq!(submit("new", &first), 204);
        assert_eq!(submit("new", &first), 403);
        assert_eq!(submit("rival", &second), 403);
        assert_ne!(new.registered_binding().unwrap(), Some(binding));
        assert_eq!(new.devices().unwrap().len(), 1);
    }
}
