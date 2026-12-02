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
//! In-memory history forgetting and explicitly reported old-epoch recovery.
//! Not an authenticated reset protocol, durable queue transition or secure erase.
use super::*;
use loro::{ContainerTrait, Frontiers, TextDelta, event::Diff};

/// Checkpoint after the last acknowledged state, BEFORE editing offline.
/// Stores only a causal position, not a second copy of historical plaintext.
/// Capture/retain it in the caller's pending-edit lifecycle. If the checkpoint
/// is no longer reconstructible, recovery MUST wait for explicit review.
pub struct RecoveryBase {
    pub(super) id: DocumentId,
    pub(super) epoch: u64,
    pub(super) frontiers: Frontiers,
}

impl RecoveryBase {
    /// The causal position alone (no text), for a caller that must keep it
    /// durably: a forget-history request waiting for the server (sync-v1 §5.7).
    pub fn frontiers_bytes(&self) -> Vec<u8> {
        self.frontiers.encode()
    }
    pub fn from_frontiers(id: DocumentId, epoch: u64, bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            id,
            epoch,
            frontiers: Frontiers::decode(bytes).map_err(|_| Error::Crdt)?,
        })
    }
}

/// Independently generated fresh document ID and creation time for a possible
/// conflict copy. The caller must also ensure uniqueness in its document store.
#[derive(Clone, Copy)]
pub struct CopyIdentity {
    pub id: DocumentId,
    pub created_at: u64,
    /// Local store revision of the source immediately before recovery.
    pub source_revision: u64,
}

/// Exact recovered TEXT operation in old-base Unicode-scalar coordinates.
/// Deleted content is deliberately NOT retained. Insert contains only actual
/// locally inserted characters, not a prefix/suffix approximation of a diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextEdit {
    pub position: usize,
    pub delete: usize,
    pub insert: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReason {
    MissingBase,
    UnavailableBase,
    MetadataNeedsReview,
    ConflictingText,
    DeletedTarget,
    ResourceLimit,
    /// KEY-03: a received item did not decrypt or verify (or depends on one
    /// that did not). It is kept in the unverified quarantine, never applied.
    Unverified,
    /// A received item opened but its content cannot be applied to the
    /// document. It is kept, never applied, until a later snapshot, epoch or
    /// purge of the document replaces it.
    Unapplied,
    /// An explicit review copy omitted one or more files absent locally.
    AttachmentsNotCopied,
}

/// Typed notification for the embedding client. This is not a UI delivery claim.
/// For conflict copies, persist/display this TOGETHER with the copy: its body
/// contains concatenated insertions only; these edits preserve boundaries and
/// deletion intent without retaining the forgotten base/deleted characters.
#[derive(Debug)]
pub struct RecoveryNotice {
    pub source_id: DocumentId,
    pub old_epoch: u64,
    pub new_epoch: u64,
    pub reason: RecoveryReason,
    pub edits: Vec<TextEdit>,
}

/// Never treat Ok as meaning that reset completed: NeedsReview leaves the
/// original entry entirely unchanged, including its recoverable offline work.
#[must_use = "handle recovery notices/copies; NeedsReview does NOT complete reset"]
pub enum EpochRecovery {
    Installed,
    Rebased,
    ConflictCopy {
        copy: Box<Entry>,
        notice: RecoveryNotice,
    },
    NeedsReview(RecoveryNotice),
}

#[derive(PartialEq, Eq)]
pub(super) struct ExtensionValue {
    pub(super) text: String,
    pub(super) typed: bool,
}
impl Entry {
    /// The immediate source and its local store revision at the time of copying.
    pub fn copy_origin(&self) -> Result<Option<(DocumentId, u64)>, Error> {
        let header = self.doc.get_map("identity");
        if header.get("copyOf").is_none() && header.get("copyOfRevision").is_none() {
            return Ok(None);
        }
        let source = attachments::decode_hex(&scalar(&header, "copyOf")?)
            .map_err(|_| Error::InvalidIdentity)?;
        let value = scalar(&header, "copyOfRevision")?;
        let revision: u64 = value.parse().map_err(|_| Error::InvalidIdentity)?;
        if revision == 0 || revision.to_string() != value || source == self.id || source == [0; 16]
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(Some((source, revision)))
    }

    pub(super) fn initialize_copy(&self, copy: &mut Self, revision: u64) -> Result<(), Error> {
        self.carry_extensions(copy)?;
        copy.edit(|entry, _| {
            let header = entry.doc.get_map("identity");
            header
                .insert("copyOf", hex(&self.id))
                .map_err(|_| Error::Crdt)?;
            header
                .insert("copyOfRevision", revision.to_string())
                .map_err(|_| Error::Crdt)
        })
    }

    // Only the winning opaque value crosses into the new document. Older
    // register values can contain content which the user already replaced.
    pub(super) fn extension_values(&self) -> Result<BTreeMap<String, ExtensionValue>, Error> {
        let registers = self.doc.get_map("registers");
        let mut winners = BTreeMap::new();
        for key in registers.keys() {
            let (field, rank) = split_register(key.as_str())?;
            if (field.starts_with("meta/") || field.starts_with("app/"))
                && winners
                    .get(field)
                    .is_none_or(|(old, _): &(String, ExtensionValue)| rank > old.as_str())
            {
                winners.insert(
                    field.to_owned(),
                    (
                        rank.to_owned(),
                        ExtensionValue {
                            text: scalar(&registers, key.as_str())?,
                            typed: field.starts_with("meta/") && self.is_typed_metadata(&key),
                        },
                    ),
                );
            }
        }
        Ok(winners
            .into_iter()
            .map(|(key, (_, value))| (key, value))
            .collect())
    }

    fn carry_extensions(&self, target: &mut Self) -> Result<(), Error> {
        let mut changes = self.extension_values()?;
        let existing = target.extension_values()?;
        changes.retain(|key, value| existing.get(key) != Some(value));
        if changes.is_empty() {
            return Ok(());
        }
        target.edit(|entry, clock| {
            for (field, value) in changes {
                if value.typed {
                    entry.mark_typed_metadata(&field, clock)?;
                }
                entry.write_register(&field, clock, &value.text)?;
            }
            Ok(())
        })
    }

    pub fn recovery_base(&self) -> RecoveryBase {
        RecoveryBase {
            id: self.id,
            epoch: self.epoch,
            frontiers: self.doc.oplog_frontiers(),
        }
    }

    /// Replace, never merge, with a shallow snapshot at a new causal tip.
    /// The final clock write is a barrier AFTER the epoch header write: exporting
    /// at that tip retains neither old text operations nor the old header value.
    /// Drops this Entry's old Loro instance only after a complete validated build.
    /// External packets, backups, SQLCipher rows and heap pages are NOT erased.
    pub fn forget_history(&mut self) -> Result<Packet, Error> {
        let mut candidate = self.staged()?;
        candidate.materialize_legacy_activity()?;
        candidate.epoch = self.epoch.checked_add(1).ok_or(Error::ClockExhausted)?;
        candidate
            .doc
            .get_map("identity")
            .insert("epoch", format!("{:016x}", candidate.epoch))
            .map_err(|_| Error::Crdt)?;
        let clock = candidate.next_clock()?;
        candidate
            .doc
            .get_map("clocks")
            .insert(&hex(&candidate.replica.device_id), clock)
            .map_err(|_| Error::Crdt)?;
        candidate.doc.commit();
        candidate.validate()?;
        let tip = candidate.doc.oplog_frontiers();
        let packet = candidate.export(ExportMode::ShallowSnapshot(std::borrow::Cow::Borrowed(
            &tip,
        )))?;
        let replacement = Self::from_snapshot(&packet, self.replica, self.budget)?;
        if !replacement.doc.is_shallow()
            || replacement.doc.get_deep_value() != candidate.doc.get_deep_value()
        {
            return Err(Error::Crdt);
        }
        *self = replacement;
        Ok(packet)
    }

    /// Accept an explicitly chosen remote epoch, discarding local work. IDs
    /// still shared across the transition must retain their immutable anchors.
    #[cfg(all(
        feature = "native-store",
        any(target_os = "linux", target_os = "android")
    ))]
    pub(crate) fn accept_sync_epoch(&self, packet: &Packet) -> Result<Self, Error> {
        let replacement = Self::from_snapshot(packet, self.replica, self.budget)?;
        if replacement.id != self.id
            || replacement.kind()? != self.kind()?
            || replacement.created_at != self.created_at
            || replacement.created_by != self.created_by
            || replacement.copy_origin()? != self.copy_origin()?
            || replacement.import_origin()? != self.import_origin()?
        {
            return Err(Error::InvalidIdentity);
        }
        if replacement.epoch <= self.epoch {
            return Err(Error::WrongEpoch);
        }
        if !replacement.doc.is_shallow() {
            return Err(Error::NotShallow);
        }
        self.check_shared_attachment_anchors(&replacement, true)?;
        Ok(replacement)
    }

    /// Caller authenticates/authorizes the new epoch and serializes resets.
    /// Newer epochs may skip intermediate epochs for a long-offline replica.
    /// Old Loro bytes are NEVER imported into the replacement. With a usable
    /// checkpoint, recover actual local text edits from old history; otherwise
    /// keep the original and require explicit review, rather than copy old text.
    ///
    /// This operates on in-memory Entries only. Existing native-store commits
    /// deliberately reject epoch changes; durable installation/queue quarantine
    /// and notification persistence must be implemented by the lifecycle layer.
    pub fn recover_epoch(
        &mut self,
        packet: &Packet,
        base: Option<&RecoveryBase>,
        copy_identity: CopyIdentity,
    ) -> Result<EpochRecovery, Error> {
        self.ensure_live()?;
        if packet.doc_id != self.id {
            return Err(Error::WrongDocument);
        }
        if packet.epoch <= self.epoch {
            return Err(Error::WrongEpoch);
        }
        let mut replacement = Self::from_snapshot(packet, self.replica, self.budget)?;
        if !replacement.doc.is_shallow() {
            return Err(Error::NotShallow);
        }
        if replacement.kind()? != self.kind()?
            || replacement.created_at != self.created_at
            || replacement.created_by != self.created_by
            || replacement.copy_origin()? != self.copy_origin()?
            || replacement.import_origin()? != self.import_origin()?
        {
            return Err(Error::InvalidIdentity);
        }
        let notice = |reason, edits| RecoveryNotice {
            source_id: self.id,
            old_epoch: self.epoch,
            new_epoch: packet.epoch,
            reason,
            edits,
        };
        let Some(base) = base else {
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::MissingBase,
                Vec::new(),
            )));
        };
        if base.id != self.id || base.epoch != self.epoch {
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::UnavailableBase,
                Vec::new(),
            )));
        }
        // Loro 1.17.1 explicitly does not implement fork_at on shallow docs.
        // Checkout on a throwaway snapshot supports retained shallow checkpoints
        // without detaching/mutating the active entry or retaining a second base.
        let old_base = self.staged()?.doc;
        if old_base.checkout(&base.frontiers).is_err() {
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::UnavailableBase,
                Vec::new(),
            )));
        }
        // Use the actual CRDT diff, NOT longest-prefix/suffix replacement: that
        // approximation can inadvertently copy forgotten unchanged text BETWEEN
        // two independent local edits. Unknown metadata is not silently dropped.
        let base_metadata = metadata(&old_base);
        let Some(edits) = self.local_text_edits(base, &old_base) else {
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::UnavailableBase,
                Vec::new(),
            )));
        };
        if base_metadata != metadata(&self.doc) {
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::MetadataNeedsReview,
                edits,
            )));
        }
        self.check_attachment_anchors(&replacement)?;
        if self.kind()? != "entry" {
            if edits.is_empty() {
                *self = replacement;
                return Ok(EpochRecovery::Installed);
            }
            return Ok(EpochRecovery::NeedsReview(notice(
                RecoveryReason::MetadataNeedsReview,
                edits,
            )));
        }
        let deleted_target = replacement.is_deleted()?;
        if edits.is_empty() || (!deleted_target && replacement.markdown() == self.markdown()) {
            *self = replacement;
            return Ok(EpochRecovery::Installed);
        }
        // Conservative three-way policy: an unchanged base is unambiguous. If
        // the remote visible text changed, retain only proven local insertions
        // and deletion intent in a separately notified conflict copy. Do not
        // guess anchors, resurrect an old base, or overwrite remote intent.
        // Replaying an old edit after a newer tombstone would falsely make it
        // causally-after-delete and hide the original delete/edit conflict.
        // Preserve it as an explicitly notified copy instead, even if the
        // visible text base is identical.
        let mut reason = if deleted_target {
            RecoveryReason::DeletedTarget
        } else {
            RecoveryReason::ConflictingText
        };
        if !deleted_target && replacement.markdown() == old_base.get_text("text").to_string() {
            let mut ok = true;
            for edit in edits.iter().rev() {
                if let Err(error) = replacement.splice(edit.position, edit.delete, &edit.insert) {
                    if error != Error::TooLarge && error != Error::ClockExhausted {
                        return Err(error);
                    }
                    ok = false;
                    reason = RecoveryReason::ResourceLimit;
                    break;
                }
            }
            if ok {
                if replacement.markdown() != self.markdown() {
                    return Err(Error::Crdt);
                }
                *self = replacement;
                return Ok(EpochRecovery::Rebased);
            }
            // A partial candidate is NEVER published; rebuild the authoritative
            // replacement before returning a successful conflict-copy outcome.
            replacement = Self::from_snapshot(packet, self.replica, self.budget)?;
        }
        check_identity(copy_identity.id, self.replica)?;
        if copy_identity.id == self.id {
            return Err(Error::InvalidIdentity);
        }
        let inserts: String = edits.iter().map(|edit| edit.insert.as_str()).collect();
        let mut copy = Self::create(
            copy_identity.id,
            0,
            self.replica,
            self.budget,
            copy_identity.created_at,
            &replacement.entry_date()?,
            &inserts,
        )?;
        self.initialize_copy(&mut copy, copy_identity.source_revision)?;
        let old_privacy = self.privacy()?;
        let new_privacy = replacement.privacy()?;
        if old_privacy.hidden_from_ai || new_privacy.hidden_from_ai {
            copy.set_privacy(PrivacyFlag::HiddenFromAi, true)?;
        }
        if old_privacy.encrypted_only || new_privacy.encrypted_only {
            copy.set_privacy(PrivacyFlag::EncryptedOnly, true)?;
        }
        let notice = notice(reason, edits);
        *self = replacement;
        Ok(EpochRecovery::ConflictCopy {
            copy: Box::new(copy),
            notice,
        })
    }

    /// sync-v1 §5.7: carry this entry's changes since `base` onto `target`, the
    /// epoch this device made from exactly that state (a forget whose answer was
    /// lost while the record was edited). No conflict is possible — the target
    /// holds the base's state — so each change is replayed through the same
    /// operation a user edit takes (text from the exact CRDT diff, entry date,
    /// tags, privacy, trash, attachments with their captions and removals), and
    /// each records its own activity. `Err` for a change it cannot replay (a
    /// review resolved meanwhile): the caller asks for review instead. Never use
    /// it for an epoch made elsewhere: that needs [`Self::recover_epoch`].
    pub fn carry_onto(&self, base: &RecoveryBase, target: &mut Entry) -> Result<(), Error> {
        self.ensure_live()?;
        if base.id != self.id || target.id != self.id {
            return Err(Error::WrongDocument);
        }
        if base.epoch != self.epoch || target.epoch <= self.epoch {
            return Err(Error::WrongEpoch);
        }
        let old_base = self.staged()?.doc;
        old_base
            .checkout(&base.frontiers)
            .map_err(|_| Error::Crdt)?;
        let edits = self.local_text_edits(base, &old_base).ok_or(Error::Crdt)?;
        let mut t = target.staged()?;
        if t.markdown() != old_base.get_text("text").to_string() {
            return Err(Error::Crdt);
        }
        // Н21: the epoch keeps the deletions it was built with. One made since
        // (even after a restore, so the flag reads the same) is replayed with
        // its own time: the 30 days in the trash count from the last deletion.
        let deleted_again = |target: ReviewTarget| -> Result<bool, Error> {
            Ok(self.deletion_marks(target)? != t.deletion_marks(target)?)
        };
        let entry_deleted_again = deleted_again(ReviewTarget::Entry)?;
        let mut attachments_deleted_again = std::collections::BTreeSet::new();
        for id in t.attachments()?.keys() {
            if deleted_again(ReviewTarget::Attachment(*id))? {
                attachments_deleted_again.insert(*id);
            }
        }
        // Н18: adjacent edits (old-base positions) become one replacement, and
        // the replacements that shrink the text go first: no intermediate text
        // is larger than the result, which fits the budget. Each position
        // shifts by what was applied before it.
        let old_text: Vec<char> = old_base.get_text("text").to_string().chars().collect();
        let mut merged: Vec<TextEdit> = Vec::new();
        for edit in &edits {
            match merged.last_mut() {
                Some(m) if m.position + m.delete == edit.position => {
                    m.delete += edit.delete;
                    m.insert.push_str(&edit.insert);
                }
                _ => merged.push(edit.clone()),
            }
        }
        let growth = |e: &TextEdit| -> Result<i64, Error> {
            let removed: usize = old_text
                .get(e.position..e.position + e.delete)
                .ok_or(Error::InvalidPosition)?
                .iter()
                .map(|c| c.len_utf8())
                .sum();
            Ok(e.insert.len() as i64 - removed as i64)
        };
        let mut order: Vec<(i64, usize)> = merged
            .iter()
            .enumerate()
            .map(|(i, e)| growth(e).map(|g| (g, i)))
            .collect::<Result<_, _>>()?;
        order.sort();
        let mut applied: Vec<usize> = Vec::new();
        for (_, i) in order {
            let e = &merged[i];
            let shift: i64 = applied
                .iter()
                .map(|&j| &merged[j])
                .filter(|a| a.position < e.position)
                .map(|a| a.insert.chars().count() as i64 - a.delete as i64)
                .sum();
            let at =
                usize::try_from(e.position as i64 + shift).map_err(|_| Error::InvalidPosition)?;
            t.splice(at, e.delete, &e.insert)?;
            applied.push(i);
        }
        // Н18/Н19: a review resolved after the epoch was built is replayed as
        // the decision itself, on the same pending review (the epoch holds the
        // base's activity): restore or keep deleted, whatever this entry shows.
        let mut reviewed = vec![ReviewTarget::Entry];
        reviewed.extend(
            t.attachments()?
                .keys()
                .map(|id| ReviewTarget::Attachment(*id)),
        );
        for target in reviewed {
            let (pending, resolved_here, deleted) = match target {
                ReviewTarget::Entry => (t.review()?, self.review()?.is_none(), self.is_deleted()?),
                ReviewTarget::Attachment(id) => match self.attachment(id)? {
                    Some(a) => (
                        t.attachment_review(id)?,
                        self.attachment_review(id)?.is_none(),
                        a.deleted,
                    ),
                    None => continue,
                },
            };
            if let (Some(notice), true) = (pending, resolved_here) {
                let choice = if deleted {
                    ReviewChoice::KeepDeleted
                } else {
                    ReviewChoice::Restore
                };
                t.resolve_review(&notice.token, choice)?;
            }
        }
        if self.entry_date()? != t.entry_date()? {
            t.set_entry_date(&self.entry_date()?)?;
        }
        let parent = self.journal_parent()?;
        if parent != t.journal_parent()? {
            t.set_journal_parent(parent)?;
        }
        self.copy_tag_ids_to(&mut t)?;
        self.copy_contact_links_to(&mut t)?;
        let tags = t.tags()?;
        for (tag, present) in self.tags()? {
            if tags.get(&tag) != Some(&present) {
                t.set_tag(&tag, present)?;
            }
        }
        let (now, then) = (self.privacy()?, t.privacy()?);
        if now.hidden_from_ai != then.hidden_from_ai {
            t.set_privacy(PrivacyFlag::HiddenFromAi, now.hidden_from_ai)?;
        }
        if now.encrypted_only != then.encrypted_only {
            t.set_privacy(PrivacyFlag::EncryptedOnly, now.encrypted_only)?;
        }
        for (id, a) in self.attachments()? {
            let removed_at = || {
                self.deletion_time(ReviewTarget::Attachment(id))
                    .map(|at| at.unwrap_or(0))
            };
            match t.attachment(id)? {
                None => {
                    t.add_named_attachment(
                        &AttachmentSpec {
                            id,
                            blob_id: a.blob_id,
                            mime: a.mime.clone(),
                            size: a.size,
                            created_at: a.created_at,
                            caption: a.caption.clone(),
                            file_key: a.file_key.clone(),
                        },
                        a.file_name.as_deref(),
                    )?;
                    if a.deleted {
                        t.remove_attachment(id, removed_at()?)?;
                    }
                }
                Some(old) => {
                    if old.caption != a.caption {
                        t.set_attachment_caption(id, &a.caption)?;
                    }
                    match (old.deleted, a.deleted) {
                        (false, true) => t.remove_attachment(id, removed_at()?)?,
                        (true, false) => t.restore_attachment(id)?,
                        (true, true) if attachments_deleted_again.contains(&id) => {
                            t.restore_attachment(id)?;
                            t.remove_attachment(id, removed_at()?)?
                        }
                        _ => {}
                    }
                }
            }
        }
        match (t.is_deleted()?, self.is_deleted()?) {
            (false, true) => {
                let at = self.deletion_time(ReviewTarget::Entry)?.unwrap_or(0);
                t.mark_deleted(at)?
            }
            (true, false) => t.restore()?,
            (true, true) if entry_deleted_again => {
                let at = self.deletion_time(ReviewTarget::Entry)?.unwrap_or(0);
                t.restore()?;
                t.mark_deleted(at)?
            }
            _ => {}
        }
        self.carry_extensions(&mut t)?;
        if let Some(stamp) = self.modified_at()? {
            t.doc
                .get_map("modifiedHlc")
                .insert(
                    &hex(&self.replica.device_id),
                    format!("{:016x}{:016x}", stamp.physical_ms, stamp.logical),
                )
                .map_err(|_| Error::Crdt)?;
            t.doc.commit();
        }
        // Everything a user sees must now match; anything else (a review
        // resolved meanwhile, a field this replay does not know) is not carried.
        let same_attachments = {
            let (x, y) = (self.attachments()?, t.attachments()?);
            x.len() == y.len()
                && x.iter().all(|(id, a)| {
                    y.get(id).is_some_and(|b| {
                        (
                            a.blob_id,
                            &a.mime,
                            a.size,
                            a.created_at,
                            &a.caption,
                            a.deleted,
                        ) == (
                            b.blob_id,
                            &b.mime,
                            b.size,
                            b.created_at,
                            &b.caption,
                            b.deleted,
                        ) && a.file_key.as_bytes() == b.file_key.as_bytes()
                    })
                })
        };
        let mut same_reviews = t.review()?.is_some() == self.review()?.is_some();
        for id in self.attachments()?.keys() {
            same_reviews &=
                t.attachment_review(*id)?.is_some() == self.attachment_review(*id)?.is_some();
        }
        // Only for what is in the trash: a deletion restored since has no time
        // left to keep.
        let mut same_trash_time = !self.is_deleted()?
            || t.deletion_time(ReviewTarget::Entry)? == self.deletion_time(ReviewTarget::Entry)?;
        for (id, a) in self.attachments()? {
            let target = ReviewTarget::Attachment(id);
            same_trash_time &=
                !a.deleted || t.deletion_time(target)? == self.deletion_time(target)?;
        }
        if t.markdown() != self.markdown()
            || !same_trash_time
            || t.entry_date()? != self.entry_date()?
            || t.journal_parent()? != parent
            || t.tag_references()? != self.tag_references()?
            || t.tags()? != self.tags()?
            || t.privacy()? != self.privacy()?
            || t.is_deleted()? != self.is_deleted()?
            || !same_attachments
            || !same_reviews
        {
            return Err(Error::ReviewRequired);
        }
        t.validate()?;
        target.check_attachment_anchors(&t)?;
        t.snapshot()?;
        *target = t;
        Ok(())
    }

    pub(super) fn local_text_edits(
        &self,
        base: &RecoveryBase,
        old_base: &LoroDoc,
    ) -> Option<Vec<TextEdit>> {
        // Diff may checkout internally. Confine it to the throwaway document;
        // capture the checkpoint value first, so active state never depends on
        // Loro restoring its checkout mode after either success or failure.
        let mut text: Vec<char> = old_base.get_text("text").to_string().chars().collect();
        let text_id = old_base.get_text("text").id();
        let diff = old_base
            .diff(&base.frontiers, &self.doc.oplog_frontiers())
            .ok()?;
        let mut edits = Vec::new();
        let mut position = 0usize;
        for (id, diff) in diff.iter() {
            if id != &text_id {
                continue;
            }
            let Diff::Text(delta) = diff else { return None };
            for item in delta {
                match item {
                    TextDelta::Retain { retain, attributes } => {
                        if attributes.as_ref().is_some_and(|a| !a.is_empty()) {
                            return None;
                        }
                        position = position.checked_add(*retain)?;
                    }
                    TextDelta::Insert { insert, attributes } => {
                        if attributes.as_ref().is_some_and(|a| !a.is_empty()) {
                            return None;
                        }
                        edits.push(TextEdit {
                            position,
                            delete: 0,
                            insert: insert.clone(),
                        });
                    }
                    TextDelta::Delete { delete } => {
                        edits.push(TextEdit {
                            position,
                            delete: *delete,
                            insert: String::new(),
                        });
                        position = position.checked_add(*delete)?;
                    }
                }
            }
        }
        // Verify scalar units and complete coverage against the actual head;
        // unsupported diff semantics must not silently lose edits.
        for edit in edits.iter().rev() {
            let end = edit.position.checked_add(edit.delete)?;
            if end > text.len() {
                return None;
            }
            text.splice(edit.position..end, edit.insert.chars());
        }
        if text.into_iter().collect::<String>() != self.markdown() {
            return None;
        }
        Some(edits)
    }
}

pub(super) fn metadata(doc: &LoroDoc) -> BTreeMap<String, LoroValue> {
    let LoroValue::Map(root) = doc.get_deep_value() else {
        return BTreeMap::new();
    };
    root.iter()
        .filter(|(key, _)| {
            key.as_str() != "text"
                && key.as_str() != "clocks"
                && key.as_str() != "activity"
                && key.as_str() != "modifiedHlc"
        })
        .map(|(key, value)| (key.to_string(), value.clone()))
        .collect()
}
