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
//! Ordered delivery and transition receipts for one journal.
use super::*;

enum Effect {
    Replace(Box<Entry>),
    Retire,
    Replay,
    Superseded,
    Wait,
    Review,
}
impl WebStore {
    fn packet(&self, d: &Delivery, key: Key) -> Result<Packet, Error> {
        let c = &d.item.context;
        if c.owner_id != self.account_id() {
            return Err(Error::WrongOwner);
        }
        let ledger = self.ledger.borrow();
        let bytes = payload::Ring::new(key.amk, key.version, &ledger.keys)
            .in_stream(ledger.stream)
            .open(c, &d.item.ciphertext)?;
        if (c.kind == Kind::Purge && !bytes.is_empty())
            || (c.kind == Kind::Epoch && !payload::is_shallow(&bytes))
        {
            return Err(Error::InvalidDocument);
        }
        Ok(Packet {
            doc_id: c.doc_id,
            epoch: c.epoch,
            bytes,
        })
    }
    fn effect(&self, d: &Delivery, key: Key, force: bool) -> Result<Effect, Error> {
        let packet = self.packet(d, key)?;
        let id = packet.doc_id;
        let c = &d.item.context;
        use payload::{Admission, admission};
        let retired = self.is_retired(id)?;
        let mut row = self.load(id)?;
        let route = admission(c, retired, row.as_ref().map(|r| r.entry.epoch()));
        let l = self.ledger.borrow();
        let p = &l.progress;
        let dirty = p.forget.contains(&id)
            || p.queue
                .iter()
                .any(|q| q.item.context.doc_id == id && q.item.context.item_id != c.item_id);
        if !force
            && payload::waits_behind_transition(c, row.as_ref().map(|r| r.entry.epoch()))
            && p.reviews.iter().any(|r| r.item.context.doc_id == id)
        {
            return Ok(Effect::Wait);
        }
        if route == Admission::Superseded {
            return Ok(Effect::Superseded);
        }
        if route == Admission::Purge && retired {
            return Ok(Effect::Replay);
        }
        if route == Admission::Purge {
            return Ok(if dirty && !force {
                Effect::Review
            } else {
                Effect::Retire
            });
        }
        if c.kind == Kind::Embedding {
            return Err(Error::UnsupportedBody);
        }
        let malformed = || {
            if c.kind == Kind::Change && payload::undecodable(&packet) {
                Ok(Effect::Wait)
            } else {
                Err(Error::InvalidDocument)
            }
        };
        let entry = match row.take() {
            None => match Entry::from_snapshot(&packet, self.replica, self.budget) {
                Ok(e) => e,
                Err(e)
                    if c.kind == Kind::Change
                        && !matches!(e, documents::Error::Crdt | documents::Error::TooLarge) =>
                {
                    return Ok(Effect::Wait);
                }
                Err(_) => return malformed(),
            },
            Some(mut old) => {
                if route == Admission::Advance {
                    if c.kind == Kind::Change {
                        return Ok(Effect::Wait);
                    }
                    let replacement = old.entry.accept_sync_epoch(&packet).map_err(invalid)?;
                    if dirty && !force {
                        return Ok(Effect::Review);
                    }
                    replacement
                } else {
                    if c.kind == Kind::Epoch {
                        return Ok(Effect::Replay);
                    }
                    let before = old.entry.version();
                    match old.entry.apply(&packet) {
                        Ok(()) => {}
                        Err(documents::Error::PendingDependencies) => return Ok(Effect::Wait),
                        Err(_) => return malformed(),
                    }
                    if old.entry.version() == before {
                        return Ok(Effect::Replay);
                    }
                    old.entry
                }
            }
        };
        Ok(Effect::Replace(Box::new(entry)))
    }
    fn apply_delivery(
        &mut self,
        mut p: Progress,
        d: Delivery,
        key: Key,
    ) -> Result<ApplyResult, Error> {
        let seq = d.seq;
        let id = d.item.context.doc_id;
        let effect = self.effect(&d, key, false);
        let outcome = match effect {
            Ok(Effect::Replace(entry)) => {
                if self.rows.contains_key(&id)
                    && self
                        .load(id)?
                        .is_some_and(|s| s.entry.epoch() < entry.epoch())
                {
                    p.cancel(id)
                }
                if d.item.context.kind == Kind::Change {
                    p.account_change(id, seq, d.item.ciphertext.len())
                }
                self.write(p, &[(id, Some(&entry))])?;
                return Ok(ApplyResult::Applied(seq));
            }
            Ok(Effect::Retire) => {
                p.retire(id);
                self.write(p, &[(id, None)])?;
                return Ok(ApplyResult::Applied(seq));
            }
            Ok(Effect::Replay) => {
                if d.item.context.kind == Kind::Purge {
                    p.cancel(id);
                }
                ApplyResult::Applied(seq)
            }
            Ok(Effect::Superseded) => {
                let mut receipt = d;
                receipt.item.ciphertext.clear();
                p.quarantine.push(receipt);
                ApplyResult::Quarantined(seq)
            }
            Ok(Effect::Review) => {
                p.reviews.push(d);
                ApplyResult::NeedsReview(seq)
            }
            Ok(Effect::Wait) | Err(Error::UnsupportedBody) => {
                // Keep the original cursor and inbox intact until a review frees space.
                if d.item.context.kind == Kind::Change
                    && !fits(
                        p.pending.iter().map(|x| &x.item).chain([&d.item]),
                        WAITING_LIMIT,
                    )
                {
                    return Ok(ApplyResult::PendingDependencies);
                }
                p.pending.push(d);
                ApplyResult::Waiting(seq)
            }
            Err(Error::InvalidDocument | Error::Crypto) => {
                p.quarantine.push(d);
                ApplyResult::Quarantined(seq)
            }
            Err(e) => return Err(e),
        };
        self.commit(p)?;
        Ok(outcome)
    }
}

impl ApplyStore for WebStore {
    fn cursor(&self) -> Result<u64, Error> {
        Ok(self.ledger.borrow().progress.cursor)
    }
    fn apply_next_at(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        _at: u64,
    ) -> Result<ApplyResult, Error> {
        let mut p = self.progress();
        let seq = p.cursor + 1;
        let Some(d) = p.inbox.remove(&seq).map(Rc::unwrap_or_clone) else {
            return Ok(ApplyResult::Gap);
        };
        p.cursor = seq;
        self.apply_delivery(p, d, Key { amk, version })
    }
    fn begin_checkpoint(&mut self) -> Result<(), Error> {
        let mut p = self.progress();
        if p.provisional.is_empty() {
            return Ok(());
        }
        p.provisional.clear();
        self.commit(p)
    }
    fn checkpoint_document(
        &mut self,
        covers: u64,
        snapshot: Option<&Delivery>,
        id: Id,
        amk: &[u8; 32],
        version: u32,
        _at: u64,
    ) -> Result<DocumentReset, Error> {
        if covers < self.cursor()? || covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let mut p = self.progress();
        let key = Key { amk, version };
        let marker;
        let d = if let Some(d) = snapshot {
            let c = &d.item.context;
            if c.doc_id != id
                || c.kind != Kind::Snapshot
                || c.covers_up_to_seq.is_none_or(|v| v < covers || v >= d.seq)
            {
                return Err(Error::InvalidSequence);
            }
            d
        } else {
            let epoch = self.load(id)?.map_or(1, |r| r.entry.epoch());
            marker = Delivery {
                seq: covers | (1 << 63),
                item: self
                    .ledger
                    .borrow_mut()
                    .make(id, epoch, Kind::Purge, None, &[], key)?,
            };
            &marker
        };
        match self.effect(d, key, false) {
            Ok(Effect::Review) => {
                p.provisional.push(d.clone());
                self.commit(p)?;
                return Ok(DocumentReset::NeedsReview);
            }
            Ok(Effect::Wait) => {
                p.pending.push(d.clone());
                self.commit(p)?;
                return Ok(DocumentReset::Parked);
            }
            Ok(Effect::Retire) => {
                p.retire(id);
                self.write(p, &[(id, None)])?;
            }
            Ok(Effect::Replace(e)) => {
                self.write(p, &[(id, Some(&e))])?;
            }
            Ok(Effect::Replay | Effect::Superseded) => {}
            Err(Error::Crypto | Error::InvalidDocument) => return Ok(DocumentReset::Unverified),
            Err(e) => return Err(e),
        }
        Ok(DocumentReset::Installed)
    }
    fn finish_checkpoint(&mut self, covers: u64) -> Result<(), Error> {
        let mut p = self.progress();
        if covers < p.cursor {
            return Err(Error::CursorRewind);
        }
        if covers > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        p.cursor = covers;
        p.inbox.retain(|seq, _| *seq > covers);
        for d in std::mem::take(&mut p.provisional) {
            p.reviews
                .retain(|r| r.item.context.doc_id != d.item.context.doc_id);
            p.reviews.push(d);
        }
        self.commit(p)
    }
}

impl ReplicationStore for WebStore {
    fn stream_id(&self) -> Id {
        self.ledger.borrow().stream
    }
    fn transition_holds(&self) -> Result<BTreeSet<Id>, Error> {
        let l = self.ledger.borrow();
        let p = &l.progress;
        Ok(p.queue
            .iter()
            .filter(|q| {
                p.reviews
                    .iter()
                    .any(|r| r.item.context.doc_id == q.item.context.doc_id)
            })
            .map(|q| q.item.context.item_id)
            .collect())
    }
    fn mark_sent(&mut self, ids: &[Id]) -> Result<(), Error> {
        let mut p = self.progress();
        for id in ids {
            Rc::make_mut(
                p.queue
                    .iter_mut()
                    .find(|q| q.item.context.item_id == *id)
                    .ok_or(Error::InvalidSequence)?,
            )
            .sent = true;
        }
        self.commit(p)
    }
    fn acknowledge_at(
        &mut self,
        item: Id,
        seq: u64,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<(), Error> {
        if seq == 0 || seq > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let mut p = self.progress();
        let Some(i) = p.queue.iter().position(|q| q.item.context.item_id == item) else {
            return Ok(());
        };
        let q = Rc::unwrap_or_clone(p.queue.remove(i));
        p.own = p.own.max(seq);
        let id = q.item.context.doc_id;
        if q.item.context.kind == Kind::Epoch {
            let d = Delivery { seq, item: q.item };
            if let Effect::Replace(e) = self.effect(&d, Key { amk, version }, true)? {
                p.cancel(id);
                return self.write(p, &[(id, Some(&e))]);
            }
        }
        self.commit(p)
    }
    fn refused(&mut self, item: Id, why: Refusal) -> Result<bool, Error> {
        let mut p = self.progress();
        let i = p
            .queue
            .iter()
            .position(|q| q.item.context.item_id == item)
            .ok_or(Error::InvalidSequence)?;
        let q = Rc::make_mut(&mut p.queue[i]);
        q.sent = false;
        let done = matches!(
            (q.item.context.kind, why),
            (Kind::Purge, Refusal::DocPurged)
                | (Kind::Epoch, Refusal::StaleBase | Refusal::StaleEpoch)
        );
        if done {
            p.queue.remove(i);
        }
        self.commit(p)?;
        Ok(done)
    }
    fn quarantine_next(&mut self) -> Result<Option<u64>, Error> {
        let mut p = self.progress();
        let seq = p.cursor + 1;
        let Some(d) = p.inbox.remove(&seq).map(Rc::unwrap_or_clone) else {
            return Ok(None);
        };
        p.cursor = seq;
        p.quarantine.push(d);
        self.commit(p)?;
        Ok(Some(seq))
    }
    fn relieve_waiting(
        &mut self,
        amk: &[u8; 32],
        version: u32,
        at: u64,
        _through: u64,
    ) -> Result<bool, Error> {
        let count = self.waiting_items()?;
        self.retry_waiting(amk, version, at)?;
        Ok(self.waiting_items()? < count)
    }
    fn skip_empty(&mut self, through: u64) -> Result<u64, Error> {
        let mut p = self.progress();
        if through > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        let last = p
            .inbox
            .keys()
            .next()
            .map_or(through, |n| through.min(*n - 1));
        if last <= p.cursor {
            return Ok(p.cursor);
        }
        p.cursor = last;
        self.commit(p)?;
        Ok(last)
    }
    fn compaction_due(&self, changes: u64, bytes: u64) -> Result<Vec<Id>, Error> {
        let l = self.ledger.borrow();
        let p = &l.progress;
        Ok(p.changes
            .iter()
            .filter(|&&(id, n, b, _)| {
                (n > changes || b > bytes)
                    && !p.waiting(id)
                    && !p.forget.contains(&id)
                    && !p.queue.iter().any(|q| q.item.context.doc_id == id)
                    && !p.snapshots.iter().any(|q| q.context.doc_id == id)
            })
            .map(|t| t.0)
            .collect())
    }
    fn compaction_snapshot(
        &mut self,
        id: Id,
        amk: &[u8; 32],
        version: u32,
    ) -> Result<Option<EncryptedItem>, Error> {
        let mut p = self.progress();
        let Some(row) = self.load(id)? else {
            return Ok(None);
        };
        if p.waiting(id) || p.queue.iter().any(|q| q.item.context.doc_id == id) {
            return Ok(None);
        }
        let bytes = row.entry.snapshot().map_err(invalid)?.bytes;
        let item = self.ledger.borrow_mut().make(
            id,
            row.entry.epoch(),
            Kind::Snapshot,
            Some(p.cursor),
            &bytes,
            Key { amk, version },
        )?;
        p.snapshots.push(item.clone());
        self.commit(p)?;
        Ok(Some(item))
    }
    fn snapshot_settled(&mut self, item: Id, seq: Option<u64>) -> Result<(), Error> {
        let mut p = self.progress();
        let i = p
            .snapshots
            .iter()
            .position(|q| q.context.item_id == item)
            .ok_or(Error::InvalidSequence)?;
        let snap = p.snapshots.remove(i);
        if let Some(seq) = seq {
            p.own = p.own.max(seq);
            p.changes.retain(|t| {
                t.0 != snap.context.doc_id || t.3 > snap.context.covers_up_to_seq.unwrap_or(0)
            });
        }
        self.commit(p)
    }
    fn inflight_snapshots(&self) -> Result<Vec<EncryptedItem>, Error> {
        Ok(self.progress().snapshots)
    }
    fn forget_requests(&self) -> Result<u64, Error> {
        Ok(self.ledger.borrow().progress.forget.len() as u64)
    }
    fn initial_snapshot(&self) -> Result<Option<EncryptedItem>, Error> {
        Ok(self
            .ledger
            .borrow()
            .progress
            .snapshots
            .iter()
            .find(|i| i.context.covers_up_to_seq == Some(0))
            .cloned())
    }
    fn verify_device_progress(&mut self, server_seq: u64) -> Result<(), Error> {
        if server_seq > self.ledger.borrow().progress.own {
            return Err(Error::RestoreRequired);
        }
        Ok(())
    }
    fn retry_waiting(&mut self, amk: &[u8; 32], version: u32, _now: u64) -> Result<(), Error> {
        let mut remaining = self.waiting_items()?;
        while remaining > 0 {
            let mut p = self.progress();
            let d = p.pending.remove(0);
            match self.apply_delivery(p.clone(), d.clone(), Key { amk, version }) {
                Err(Error::MissingKey) => {
                    // Older manifests could keep a missing-key delivery here.
                    // Give it the same disposition as quarantine_next.
                    p.quarantine.push(d);
                    self.commit(p)?;
                }
                Ok(ApplyResult::Applied(_)) => {
                    remaining = self.waiting_items()?;
                    continue;
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
            remaining -= 1;
        }
        Ok(())
    }
    fn waiting_items(&self) -> Result<u64, Error> {
        Ok(self.ledger.borrow().progress.pending.len() as u64)
    }
    fn waiting_reviews(&self) -> Result<u64, Error> {
        Ok(self.ledger.borrow().progress.reviews.len() as u64)
    }
    fn prepare_forgets(&mut self, amk: &[u8; 32], version: u32) -> Result<u64, Error> {
        let mut p = self.progress();
        let mut count = 0;
        for id in p.forget.clone() {
            if p.waiting(id) || p.queue.iter().any(|q| q.item.context.doc_id == id) {
                continue;
            }
            let mut row = self.load(id)?.ok_or(Error::InvalidDocument)?;
            let packet = row.entry.forget_history().map_err(invalid)?;
            let item = self.ledger.borrow_mut().make(
                id,
                packet.epoch,
                Kind::Epoch,
                None,
                &packet.bytes,
                Key { amk, version },
            )?;
            p.queue.push(Rc::new(Queued {
                item,
                base_seq: Some(p.cursor),
                sent: false,
            }));
            count += 1;
        }
        if count > 0 {
            self.commit(p)?
        }
        Ok(count)
    }
    fn notice_count(&self) -> Result<u64, Error> {
        Ok(self.waiting_reviews()? + self.quarantine_count() as u64)
    }
    fn parked_items(&self) -> Result<u64, Error> {
        Ok(self
            .ledger
            .borrow()
            .progress
            .pending
            .iter()
            .filter(|d| d.item.context.kind == Kind::Embedding)
            .count() as u64)
    }
}

impl ReviewStore for WebStore {
    type PreparedCopy = Id;
    fn commit_review(
        &mut self,
        review: SyncReview,
        copy: Option<Id>,
        key: Key,
        now: u64,
    ) -> Result<SyncReviewResolution, Error> {
        let id = review.document;
        if self.sync_review(id)? != Some(review) {
            return Err(Error::StaleRevision);
        }
        let mut p = self.progress();
        let i = p
            .reviews
            .iter()
            .position(|d| d.item.context.doc_id == id)
            .ok_or(Error::StaleRevision)?;
        let d = p.reviews.remove(i);
        let remote = match self.effect(&d, key, true)? {
            Effect::Replace(e) => Some(e),
            Effect::Retire => None,
            _ => return Err(Error::WrongEpoch),
        };
        if remote.is_none() {
            p.retire(id);
        } else {
            p.cancel(id);
        }
        let mut changes = vec![(id, remote.as_deref())];
        let entry;
        if let Some(new) = copy {
            if self.rows.contains_key(&new) || p.retired.contains(&new) {
                return Err(Error::InvalidIdentity);
            }
            let source = self.checked(id, review.revision)?;
            entry = source
                .entry
                .copy_for_sync_review(
                    documents::CopyIdentity {
                        id: new,
                        created_at: now,
                        source_revision: review.revision,
                    },
                    |_| Err(documents::Error::InvalidAttachment),
                )
                .map_err(invalid)?;
            let packet = entry.snapshot().map_err(invalid)?;
            let item = self.ledger.borrow_mut().make(
                new,
                entry.epoch(),
                Kind::Change,
                None,
                &packet.bytes,
                key,
            )?;
            p.queue.push(Rc::new(Queued {
                item,
                sent: false,
                base_seq: None,
            }));
            changes.push((new, Some(&entry)));
        }
        self.write(p, &changes)?;
        Ok(SyncReviewResolution {
            copy,
            missing_attachments: 0,
            omitted_attachments: vec![],
            followers_deferred: self.waiting_items()? > 0,
        })
    }
}
