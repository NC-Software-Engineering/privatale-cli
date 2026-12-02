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
//! Core tombstones, causal review and simulated purged-response recovery.
//! No server protocol, durable retirement/ack, notification UI or blob cleanup.
use super::attachments::{attachment_field, decode_hex};
use super::epochs::metadata;
use super::*;
use loro::{ContainerTrait, ID};
use std::collections::BTreeSet;
use std::fmt;

pub const TRASH_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewTarget {
    Entry,
    Attachment(AttachmentId),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewChoice {
    KeepDeleted,
    Restore,
}

pub struct ReviewToken {
    id: DocumentId,
    epoch: u64,
    target: ReviewTarget,
    version: VersionVector,
}
impl fmt::Debug for ReviewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReviewToken(..)")
    }
}
#[derive(Debug)]
#[must_use = "present the review; resolve it explicitly with its token"]
pub struct ReviewNotice {
    pub target: ReviewTarget,
    pub conflicts: Vec<(String, String)>,
    pub token: ReviewToken,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeIntent {
    pub doc_id: DocumentId,
}
#[derive(Debug)]
pub enum PurgeEligibility {
    NotDeleted,
    NeedsReview(ReviewNotice),
    UntrackedDeletion,
    Waiting { eligible_at_unix_seconds: u64 },
    Ready(PurgeIntent),
}
#[derive(Debug)]
pub struct PurgeNotice {
    pub source_id: DocumentId,
    pub epoch: u64,
    pub reason: Option<RecoveryReason>,
    pub edits: Vec<TextEdit>,
}
#[must_use = "persist copy and notice together; NeedsReview does not retire the original"]
pub enum PurgeRecovery {
    Retired {
        notice: PurgeNotice,
    },
    ConflictCopy {
        copy: Box<Entry>,
        notice: PurgeNotice,
    },
    NeedsReview(PurgeNotice),
    AlreadyPurged,
}

#[derive(Clone, Copy)]
pub(super) enum ActivityKind {
    Edit(ReviewTarget),
    Delete(ReviewTarget, u64),
    Decision(ReviewTarget),
}
struct Activity {
    rank: String,
    kind: ActivityKind,
    peer: u64,
    counter: u32,
    context: BTreeMap<u64, u32>,
}
impl Activity {
    fn target(&self) -> ReviewTarget {
        match self.kind {
            ActivityKind::Edit(t) | ActivityKind::Delete(t, _) | ActivityKind::Decision(t) => t,
        }
    }
    fn is_delete(&self) -> bool {
        matches!(self.kind, ActivityKind::Delete(..))
    }
    fn edits_target(&self, target: ReviewTarget) -> bool {
        match target {
            ReviewTarget::Entry => matches!(
                self.kind,
                ActivityKind::Edit(_) | ActivityKind::Delete(ReviewTarget::Attachment(_), _)
            ),
            ReviewTarget::Attachment(id) => {
                matches!(self.kind, ActivityKind::Edit(ReviewTarget::Attachment(other)) if id == other)
            }
        }
    }
    fn sees(&self, other: &Self) -> bool {
        self.context.get(&other.peer).copied().unwrap_or(0) > other.counter
    }
}

impl Entry {
    pub fn is_purged(&self) -> bool {
        self.purged
    }
    pub(super) fn ensure_live(&self) -> Result<(), Error> {
        if self.purged {
            Err(Error::DocumentPurged)
        } else {
            Ok(())
        }
    }
    pub fn is_deleted(&self) -> Result<bool, Error> {
        self.ensure_live()?;
        Ok(self.register("deleted")? == "true")
    }
    /// Retention time is caller-provided Unix seconds, NEVER conflict ordering.
    /// Repeating an already-present tombstone does not extend its retention.
    pub fn mark_deleted(&mut self, deleted_at_unix_seconds: u64) -> Result<(), Error> {
        if self.is_deleted()? {
            return Ok(());
        }
        self.edit_with_activity(
            Some(ActivityKind::Delete(
                ReviewTarget::Entry,
                deleted_at_unix_seconds,
            )),
            |entry, clock| entry.write_register("deleted", clock, "true"),
        )
    }
    pub fn restore(&mut self) -> Result<(), Error> {
        if self.review()?.is_some() {
            return Err(Error::ReviewRequired);
        }
        if !self.is_deleted()? {
            return Ok(());
        }
        self.edit(|entry, clock| entry.write_register("deleted", clock, "false"))
    }
    pub fn review(&self) -> Result<Option<ReviewNotice>, Error> {
        self.review_for(ReviewTarget::Entry)
    }
    pub fn attachment_review(&self, id: AttachmentId) -> Result<Option<ReviewNotice>, Error> {
        self.attachment(id)?.ok_or(Error::NotFound)?;
        self.review_for(ReviewTarget::Attachment(id))
    }
    fn review_for(&self, target: ReviewTarget) -> Result<Option<ReviewNotice>, Error> {
        self.ensure_live()?;
        let deleted = match target {
            ReviewTarget::Entry => self.is_deleted()?,
            ReviewTarget::Attachment(id) => self.attachment(id)?.ok_or(Error::NotFound)?.deleted,
        };
        if !deleted {
            return Ok(None);
        }
        let events = self.activity()?;
        let deletions = maximal_deletions(&events, target);
        let acknowledgments = self.doc.get_map("reviewAcks");
        let mut conflicts = Vec::new();
        for deletion in deletions {
            for edit in events.iter().filter(|e| e.edits_target(target)) {
                // Only genuinely concurrent events conflict. A deletion that
                // observed the edit is intentional; an edit that observed the
                // complete deletion is causally after it. Neither is guessed
                // from wall time or Lamport magnitude.
                if !deletion.sees(edit)
                    && !edit.sees(deletion)
                    && acknowledgments
                        .get(&pair_key(&deletion.rank, &edit.rank))
                        .is_none()
                {
                    conflicts.push((deletion.rank.clone(), edit.rank.clone()));
                }
            }
        }
        if conflicts.is_empty() {
            return Ok(None);
        }
        conflicts.sort();
        Ok(Some(ReviewNotice {
            target,
            conflicts,
            token: ReviewToken {
                id: self.id,
                epoch: self.epoch,
                target,
                version: self.version(),
            },
        }))
    }
    /// Confirms exactly the currently displayed state. A newly arriving edit
    /// invalidates the token; unseen concurrent edits are never pre-approved.
    pub fn resolve_review(
        &mut self,
        token: &ReviewToken,
        choice: ReviewChoice,
    ) -> Result<(), Error> {
        self.ensure_live()?;
        if token.id != self.id || token.epoch != self.epoch || token.version != self.version() {
            return Err(Error::StaleReview);
        }
        let notice = self.review_for(token.target)?.ok_or(Error::StaleReview)?;
        let activity = if choice == ReviewChoice::Restore {
            Some(ActivityKind::Edit(token.target))
        } else {
            Some(ActivityKind::Decision(token.target))
        };
        self.edit_with_activity(activity, |entry, clock| {
            for (deletion, edit) in &notice.conflicts {
                entry
                    .doc
                    .get_map("reviewAcks")
                    .insert(&pair_key(deletion, edit), "1")
                    .map_err(|_| Error::Crdt)?;
            }
            let field = match token.target {
                ReviewTarget::Entry => "deleted".to_owned(),
                ReviewTarget::Attachment(id) => attachment_field(id, "deleted"),
            };
            entry.write_register(
                &field,
                clock,
                if choice == ReviewChoice::KeepDeleted {
                    "true"
                } else {
                    "false"
                },
            )
        })
    }
    /// Produces a local routing-only intent; never deletes data or sends HTTP.
    /// force means an explicit empty-trash action, not a timer bypass by retries.
    pub fn purge_eligibility(
        &self,
        now_unix_seconds: u64,
        force: bool,
    ) -> Result<PurgeEligibility, Error> {
        if !self.is_deleted()? {
            return Ok(PurgeEligibility::NotDeleted);
        }
        if let Some(review) = self.review()? {
            return Ok(PurgeEligibility::NeedsReview(review));
        }
        for id in self.attachments()?.keys() {
            if let Some(review) = self.attachment_review(*id)? {
                return Ok(PurgeEligibility::NeedsReview(review));
            }
        }
        if force {
            return Ok(PurgeEligibility::Ready(PurgeIntent { doc_id: self.id }));
        }
        let events = self.activity()?;
        let at = maximal_deletions(&events, ReviewTarget::Entry)
            .iter()
            .filter_map(|e| {
                if let ActivityKind::Delete(_, at) = e.kind {
                    Some(at)
                } else {
                    None
                }
            })
            .max();
        let Some(at) = at else {
            return Ok(PurgeEligibility::UntrackedDeletion);
        };
        let eligible = at
            .checked_add(TRASH_RETENTION_SECONDS)
            .ok_or(Error::ClockExhausted)?;
        if now_unix_seconds < eligible {
            return Ok(PurgeEligibility::Waiting {
                eligible_at_unix_seconds: eligible,
            });
        }
        Ok(PurgeEligibility::Ready(PurgeIntent { doc_id: self.id }))
    }
    /// The latest retention time among the maximal deletions of `target`
    /// (as `purge_eligibility` reads it); `None` when none is tracked.
    pub(super) fn deletion_time(&self, target: ReviewTarget) -> Result<Option<u64>, Error> {
        let events = self.activity()?;
        Ok(maximal_deletions(&events, target)
            .iter()
            .filter_map(|e| match e.kind {
                ActivityKind::Delete(_, at) => Some(at),
                _ => None,
            })
            .max())
    }
    /// The identities of the maximal deletions of `target`. A snapshot keeps
    /// them, so a different set means the target was deleted again since.
    pub(super) fn deletion_marks(
        &self,
        target: ReviewTarget,
    ) -> Result<std::collections::BTreeSet<String>, Error> {
        let events = self.activity()?;
        Ok(maximal_deletions(&events, target)
            .iter()
            .map(|e| e.rank.clone())
            .collect())
    }
    /// Trusted/simulated doc_purged indication from the caller. No HTTP client
    /// or authoritative persistent purge marker is implemented here. A completed
    /// result retires this in-memory instance only; persist copy+notice+marker
    /// atomically before retiring durable pending work in the lifecycle layer.
    pub fn recover_purged(
        &mut self,
        doc_id: DocumentId,
        base: Option<&RecoveryBase>,
        identity: CopyIdentity,
    ) -> Result<PurgeRecovery, Error> {
        if doc_id != self.id {
            return Err(Error::WrongDocument);
        }
        if self.purged {
            return Ok(PurgeRecovery::AlreadyPurged);
        }
        let notice = |reason, edits| PurgeNotice {
            source_id: self.id,
            epoch: self.epoch,
            reason,
            edits,
        };
        let Some(base) = base else {
            return Ok(PurgeRecovery::NeedsReview(notice(
                Some(RecoveryReason::MissingBase),
                Vec::new(),
            )));
        };
        if base.id != self.id || base.epoch != self.epoch {
            return Ok(PurgeRecovery::NeedsReview(notice(
                Some(RecoveryReason::UnavailableBase),
                Vec::new(),
            )));
        }
        let old_base = self.staged()?.doc;
        if old_base.checkout(&base.frontiers).is_err() {
            return Ok(PurgeRecovery::NeedsReview(notice(
                Some(RecoveryReason::UnavailableBase),
                Vec::new(),
            )));
        }
        let base_metadata = metadata(&old_base);
        let Some(edits) = self.local_text_edits(base, &old_base) else {
            return Ok(PurgeRecovery::NeedsReview(notice(
                Some(RecoveryReason::UnavailableBase),
                Vec::new(),
            )));
        };
        if base_metadata != metadata(&self.doc) {
            return Ok(PurgeRecovery::NeedsReview(notice(
                Some(RecoveryReason::MetadataNeedsReview),
                edits,
            )));
        }
        if edits.is_empty() {
            let notice = notice(None, edits);
            self.retire_purged();
            return Ok(PurgeRecovery::Retired { notice });
        }
        check_identity(identity.id, self.replica)?;
        if identity.id == self.id {
            return Err(Error::InvalidIdentity);
        }
        let inserts: String = edits.iter().map(|edit| edit.insert.as_str()).collect();
        let mut copy = Self::create(
            identity.id,
            0,
            self.replica,
            self.budget,
            identity.created_at,
            &self.entry_date()?,
            &inserts,
        )?;
        self.initialize_copy(&mut copy, identity.source_revision)?;
        let privacy = self.privacy()?;
        if privacy.hidden_from_ai {
            copy.set_privacy(super::PrivacyFlag::HiddenFromAi, true)?;
        }
        if privacy.encrypted_only {
            copy.set_privacy(super::PrivacyFlag::EncryptedOnly, true)?;
        }
        let notice = notice(None, edits);
        self.retire_purged();
        Ok(PurgeRecovery::ConflictCopy {
            copy: Box::new(copy),
            notice,
        })
    }
    fn retire_purged(&mut self) {
        self.doc = LoroDoc::new();
        self.purged = true;
    }
    pub(super) fn edit_with_activity(
        &mut self,
        kind: Option<ActivityKind>,
        change: impl FnOnce(&Self, &str) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.ensure_live()?;
        let candidate = self.staged()?;
        let before = candidate.version();
        let clock = candidate.next_clock()?;
        candidate
            .doc
            .get_map("clocks")
            .insert(&hex(&self.replica.device_id), clock.clone())
            .map_err(|_| Error::Crdt)?;
        change(&candidate, &clock)?;
        let mut anchor = None;
        if let Some(kind) = kind {
            // Activity is the LAST operation in this logical edit. Seeing its
            // anchor therefore means seeing the complete edit/deletion, even
            // if an external caller mistakenly provides partial update ranges.
            let start = before.get(&self.replica.peer_id).copied().unwrap_or(0);
            let counter = usize::try_from(start)
                .map_err(|_| Error::Crdt)?
                .checked_add(candidate.doc.get_pending_txn_len())
                .ok_or(Error::ClockExhausted)?;
            let counter = u32::try_from(counter).map_err(|_| Error::ClockExhausted)?;
            if counter > i32::MAX as u32 {
                return Err(Error::ClockExhausted);
            }
            let context = vv_summary(&before)?;
            let value = encode_activity(kind, self.replica.peer_id, counter, &context);
            candidate
                .doc
                .get_map("activity")
                .insert(&format!("{clock}/{}", hex(&self.replica.device_id)), value)
                .map_err(|_| Error::Crdt)?;
            anchor = Some(counter);
        }
        candidate.doc.commit();
        if let Some(counter) = anchor
            && !candidate
                .doc
                .oplog_frontiers()
                .iter()
                .any(|id| id.peer == self.replica.peer_id && id.counter == counter as i32)
        {
            return Err(Error::Crdt);
        }
        candidate.validate()?;
        self.check_attachment_anchors(&candidate)?;
        candidate.snapshot()?;
        *self = candidate;
        Ok(())
    }
    fn activity(&self) -> Result<Vec<Activity>, Error> {
        let mut events = self.declared_activity()?;
        let derived = self.legacy_activity(&events)?;
        events.extend(derived);
        Ok(events)
    }
    // An older/raw Loro writer can preserve unknown activity fields while not
    // emitting new witnesses. Derive its unmarked business-data tail from real
    // ChangeMeta dependencies; never infer ordering from arrival or wall time.
    // A change can contain several auto-merged logical edits, so only the tail
    // AFTER its last witnessed edit is untracked, not the whole change.
    fn legacy_activity(&self, declared: &[Activity]) -> Result<Vec<Activity>, Error> {
        let root = self
            .doc
            .frontiers_to_vv(&self.doc.shallow_since_frontiers())
            .ok_or(Error::InvalidSchema)?;
        let root_summary = vv_summary(&root)?;
        let ignored = [
            "identity",
            "clocks",
            "activity",
            "reviewAcks",
            "modifiedHlc",
        ]
        .map(|name| self.doc.get_map(name).id());
        let known_ranks: BTreeSet<_> = declared.iter().map(|e| e.rank.as_str()).collect();
        let mut anchors: BTreeMap<u64, BTreeSet<u32>> = BTreeMap::new();
        for event in declared {
            anchors.entry(event.peer).or_default().insert(event.counter);
        }
        let mut result = Vec::new();
        for (peer, end) in vv_summary(&self.version())? {
            let mut cursor = root_summary.get(&peer).copied().unwrap_or(0);
            while cursor < end {
                let id = ID::new(
                    peer,
                    i32::try_from(cursor).map_err(|_| Error::InvalidSchema)?,
                );
                let change = self
                    .doc
                    .try_get_change(id)
                    .map_err(|_| Error::Crdt)?
                    .ok_or(Error::InvalidSchema)?;
                let start = u32::try_from(change.id.counter).map_err(|_| Error::InvalidSchema)?;
                let change_end = start
                    .checked_add(u32::try_from(change.len).map_err(|_| Error::TooLarge)?)
                    .ok_or(Error::InvalidSchema)?
                    .min(end);
                if change_end <= cursor {
                    return Err(Error::InvalidSchema);
                }
                let last = anchors
                    .get(&peer)
                    .and_then(|set| set.range(start..change_end).next_back())
                    .copied();
                let tail_start = last.map_or(cursor, |last| cursor.max(last + 1));
                if tail_start < change_end {
                    let changed = self
                        .doc
                        .try_get_changed_containers_in(
                            ID::new(peer, tail_start as i32),
                            (change_end - tail_start) as usize,
                        )
                        .map_err(|_| Error::Crdt)?;
                    if changed.iter().any(|container| !ignored.contains(container)) {
                        let vv = self
                            .doc
                            .frontiers_to_vv(&change.deps)
                            .unwrap_or_else(|| root.clone());
                        let mut context = vv_summary(&vv)?;
                        if tail_start == 0 {
                            context.remove(&peer);
                        } else {
                            context.insert(peer, tail_start);
                        }
                        let counter = change_end - 1;
                        let rank = format!("legacy/{peer:016x}/{counter:08x}");
                        if !known_ranks.contains(rank.as_str()) {
                            result.push(Activity {
                                rank,
                                kind: ActivityKind::Edit(ReviewTarget::Entry),
                                peer,
                                counter,
                                context,
                            });
                        }
                    }
                }
                cursor = change_end;
            }
        }
        Ok(result)
    }
    // Shallow GC removes ChangeMeta used by the fallback above. Preserve its
    // causal witnesses (NO text/key payload) before cutting history, so pending
    // reviews and their acknowledgments survive compaction.
    pub(super) fn materialize_legacy_activity(&self) -> Result<(), Error> {
        let declared = self.declared_activity()?;
        for event in self.legacy_activity(&declared)? {
            let value = encode_activity(event.kind, event.peer, event.counter, &event.context);
            self.doc
                .get_map("activity")
                .insert(&event.rank, value)
                .map_err(|_| Error::Crdt)?;
        }
        self.doc.commit();
        Ok(())
    }
    fn declared_activity(&self) -> Result<Vec<Activity>, Error> {
        map_entries(&self.doc.get_map("activity"))?
            .into_iter()
            .map(|(rank, value)| {
                let LoroValue::String(value) = value.get_deep_value() else {
                    return Err(Error::InvalidSchema);
                };
                parse_activity(rank, value.as_str())
            })
            .collect()
    }
    pub(super) fn activity_clock_max(&self) -> Result<u64, Error> {
        self.doc
            .get_map("activity")
            .keys()
            .map(|rank| rank_clock(&rank))
            .try_fold(0, |max, next| Ok(max.max(next?)))
    }
    pub(super) fn validate_activity(&self) -> Result<(), Error> {
        let events = self.activity()?;
        let vv = vv_summary(&self.version())?;
        let root = self
            .doc
            .frontiers_to_vv(&self.doc.shallow_since_frontiers())
            .ok_or(Error::InvalidSchema)?;
        let root_summary = vv_summary(&root)?;
        let activity_id = self.doc.get_map("activity").id();
        for event in &events {
            if vv.get(&event.peer).copied().unwrap_or(0) <= event.counter
                || event.context.get(&event.peer).copied().unwrap_or(0) > event.counter
                || event
                    .context
                    .iter()
                    .any(|(p, c)| vv.get(p).copied().unwrap_or(0) < *c)
            {
                return Err(Error::InvalidSchema);
            }
            // Check retained witnesses against actual change dependencies, not
            // merely against the upper bound of the final VV. Otherwise a
            // well-formed lying context could pretend it observed a concurrent
            // deletion. Below the shallow root the historical graph is gone;
            // those preserved witnesses are part of the trusted reset snapshot.
            if event.counter >= root_summary.get(&event.peer).copied().unwrap_or(0) {
                let id = ID::new(event.peer, event.counter as i32);
                let change = self
                    .doc
                    .try_get_change(id)
                    .map_err(|_| Error::Crdt)?
                    .ok_or(Error::InvalidSchema)?;
                let deps = self
                    .doc
                    .frontiers_to_vv(&change.deps)
                    .unwrap_or_else(|| root.clone());
                let expected = vv_summary(&deps)?;
                if event
                    .context
                    .iter()
                    .any(|(p, c)| *p != event.peer && expected.get(p).copied().unwrap_or(0) != *c)
                    || expected.iter().any(|(p, c)| {
                        *p != event.peer && event.context.get(p).copied().unwrap_or(0) != *c
                    })
                    || event.context.get(&event.peer).copied().unwrap_or(0)
                        < change.id.counter as u32
                {
                    return Err(Error::InvalidSchema);
                }
                if !event.rank.starts_with("legacy/")
                    && !self
                        .doc
                        .try_get_changed_containers_in(id, 1)
                        .map_err(|_| Error::Crdt)?
                        .contains(&activity_id)
                {
                    return Err(Error::InvalidSchema);
                }
            }
            if let ReviewTarget::Attachment(id) = event.target()
                && self.attachment_node(id)?.is_none()
            {
                return Err(Error::InvalidAttachment);
            }
        }
        let by_rank: BTreeMap<_, _> = events.iter().map(|e| (e.rank.as_str(), e)).collect();
        for (key, value) in map_entries(&self.doc.get_map("reviewAcks"))? {
            if value.get_deep_value() != LoroValue::String("1".into()) {
                return Err(Error::InvalidSchema);
            }
            let (d, e) = key.split_once('|').ok_or(Error::InvalidSchema)?;
            let deletion = by_rank.get(d).ok_or(Error::InvalidSchema)?;
            let edit = by_rank.get(e).ok_or(Error::InvalidSchema)?;
            if !deletion.is_delete() || !edit.edits_target(deletion.target()) {
                return Err(Error::InvalidSchema);
            }
        }
        Ok(())
    }
}

fn maximal_deletions(events: &[Activity], target: ReviewTarget) -> Vec<&Activity> {
    let mut latest: BTreeMap<u64, &Activity> = BTreeMap::new();
    for event in events
        .iter()
        .filter(|e| e.target() == target && e.is_delete())
    {
        if latest
            .get(&event.peer)
            .is_none_or(|old| old.counter < event.counter)
        {
            latest.insert(event.peer, event);
        }
    }
    let deletes: Vec<_> = latest.values().copied().collect();
    deletes
        .iter()
        .copied()
        .filter(|old| {
            !deletes
                .iter()
                .any(|new| new.rank != old.rank && new.sees(old))
        })
        .collect()
}
fn pair_key(deletion: &str, edit: &str) -> String {
    format!("{deletion}|{edit}")
}
fn rank_clock(rank: &str) -> Result<u64, Error> {
    if let Some(tail) = rank.strip_prefix("legacy/") {
        let (peer, counter) = tail.split_once('/').ok_or(Error::InvalidSchema)?;
        if !canonical_hex(peer, 16) || !canonical_hex(counter, 8) {
            return Err(Error::InvalidSchema);
        }
        return Ok(0);
    }
    let (clock, actor) = rank.split_once('/').ok_or(Error::InvalidSchema)?;
    if !canonical_hex(clock, 16) || !canonical_hex(actor, 32) {
        return Err(Error::InvalidSchema);
    }
    u64::from_str_radix(clock, 16).map_err(|_| Error::InvalidSchema)
}
fn vv_summary(vv: &VersionVector) -> Result<BTreeMap<u64, u32>, Error> {
    vv.iter()
        .filter(|(_, c)| **c != 0)
        .map(|(p, c)| {
            if *p == 0 || *c < 0 {
                return Err(Error::InvalidSchema);
            }
            Ok((*p, *c as u32))
        })
        .collect()
}
fn encode_activity(kind: ActivityKind, peer: u64, counter: u32, vv: &BTreeMap<u64, u32>) -> String {
    let (action, target, at) = match kind {
        ActivityKind::Edit(t) => ('e', t, 0),
        ActivityKind::Delete(t, at) => ('d', t, at),
        ActivityKind::Decision(t) => ('c', t, 0),
    };
    let target = match target {
        ReviewTarget::Entry => "doc".to_owned(),
        ReviewTarget::Attachment(id) => hex(&id),
    };
    let context = vv
        .iter()
        .map(|(p, c)| format!("{p:016x}:{c:08x}"))
        .collect::<Vec<_>>()
        .join(",");
    format!("{action}:{target}|{at:016x}|{peer:016x}|{counter:08x}|{context}")
}
fn parse_activity(rank: String, value: &str) -> Result<Activity, Error> {
    rank_clock(&rank)?;
    let parts: Vec<_> = value.split('|').collect();
    if parts.len() != 5
        || !canonical_hex(parts[1], 16)
        || !canonical_hex(parts[2], 16)
        || !canonical_hex(parts[3], 8)
    {
        return Err(Error::InvalidSchema);
    }
    let (action, target) = parts[0].split_once(':').ok_or(Error::InvalidSchema)?;
    let target = if target == "doc" {
        ReviewTarget::Entry
    } else {
        ReviewTarget::Attachment(decode_hex(target)?)
    };
    let at = u64::from_str_radix(parts[1], 16).map_err(|_| Error::InvalidSchema)?;
    let kind = match action {
        "e" if at == 0 => ActivityKind::Edit(target),
        "c" if at == 0 => ActivityKind::Decision(target),
        "d" => ActivityKind::Delete(target, at),
        _ => return Err(Error::InvalidSchema),
    };
    let peer = u64::from_str_radix(parts[2], 16).map_err(|_| Error::InvalidSchema)?;
    let counter = u32::from_str_radix(parts[3], 16).map_err(|_| Error::InvalidSchema)?;
    if peer == 0 || counter > i32::MAX as u32 {
        return Err(Error::InvalidSchema);
    }
    if rank.starts_with("legacy/")
        && (rank != format!("legacy/{peer:016x}/{counter:08x}")
            || !matches!(kind, ActivityKind::Edit(ReviewTarget::Entry)))
    {
        return Err(Error::InvalidSchema);
    }
    let mut context = BTreeMap::new();
    let mut previous = None;
    if !parts[4].is_empty() {
        for pair in parts[4].split(',') {
            let (p, c) = pair.split_once(':').ok_or(Error::InvalidSchema)?;
            if !canonical_hex(p, 16) || !canonical_hex(c, 8) {
                return Err(Error::InvalidSchema);
            }
            let p = u64::from_str_radix(p, 16).map_err(|_| Error::InvalidSchema)?;
            let c = u32::from_str_radix(c, 16).map_err(|_| Error::InvalidSchema)?;
            if p == 0 || c == 0 || c > i32::MAX as u32 || previous.is_some_and(|old| old >= p) {
                return Err(Error::InvalidSchema);
            }
            context.insert(p, c);
            previous = Some(p);
        }
    }
    Ok(Activity {
        rank,
        kind,
        peer,
        counter,
        context,
    })
}
