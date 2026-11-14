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

/// Independently generated fresh document ID and creation time for a possible
/// conflict copy. The caller must also ensure uniqueness in its document store.
#[derive(Clone, Copy)]
pub struct CopyIdentity {
    pub id: DocumentId,
    pub created_at: u64,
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

impl Entry {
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
        if replacement.created_at != self.created_at || replacement.created_by != self.created_by {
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
