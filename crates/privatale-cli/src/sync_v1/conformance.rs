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
use super::server::MAX_QUOTA;
use super::wire::{MAX_PUSH_ITEMS, uuid_string};
use privatale_core::{
    native_store::EncryptedItem,
    sync_item_v1::{self, Context, Kind},
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// Synthetic AMK; never a real key.
const AMK: [u8; 32] = [0x5a; 32];

/// Out-of-band control a test environment provides (never part of the wire).
pub trait Harness {
    type Ex: Exchange + Send + 'static;
    /// A fresh native session for synthetic owner slot `owner` (0..=3). Slots
    /// 2 and 3 are used by one scenario each, so their logs start empty.
    fn session(&mut self, owner: u8) -> (Self::Ex, Zeroizing<String>);
    fn advance_days(&mut self, days: u64);
    fn set_quota(&mut self, owner: u8, bytes: u64);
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
    macro_rules! run {
        ($($name:ident),*) => {$(
            out.push((stringify!($name), $name(h)));
        )*};
    }
    run!(
        roundtrip_preserves_aad_fields,
        account_is_the_session_owner,
        push_is_idempotent_by_item_id,
        backlog_pages_by_limit,
        batch_and_request_limits,
        owner_isolation_and_auth,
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
        concurrent_pushes_never_skip
    );
    out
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
    match pull_all(&mut a, seqs[0] - 1, 256) {
        Ok((got, _)) => {
            for (s, i) in &got {
                ensure!(
                    !(i.context.doc_id == doc && *s <= covered && i.context.kind == Kind::Change),
                    "covered change {s} kept"
                );
            }
        }
        Err(SyncError::CursorExpired { .. }) => {}
        Err(e) => return Err(format!("{e:?}")),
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
    let epoch = sealed(
        owner_bytes(0),
        a.device(),
        doc,
        Kind::Epoch,
        2,
        None,
        1,
        b"shallow",
    );
    let eseq = stored(&mut a, &epoch)?;
    let stale = change(&b, 0, doc, 1, "offline-edit");
    ensure!(
        push_one(&mut b, &stale)?.0 == PushStatus::StaleEpoch,
        "old epoch accepted"
    );
    let again = sealed(
        owner_bytes(0),
        b.device(),
        doc,
        Kind::Epoch,
        2,
        None,
        1,
        b"dup-epoch",
    );
    ensure!(
        push_one(&mut b, &again)?.0 == PushStatus::StaleEpoch,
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
    ensure!(
        matches!(idle.pull(cursor, 10), Err(SyncError::CursorExpired { .. })),
        "idle cursor not expired"
    );
    let ck = idle.checkpoint().map_err(|e| format!("{e:?}"))?;
    pull_all(&mut idle, ck.covers, 256).map_err(|e| format!("after reset: {e:?}"))?;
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
