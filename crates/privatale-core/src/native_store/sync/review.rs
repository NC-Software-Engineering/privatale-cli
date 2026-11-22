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
//! Explicit, revision-bound review of a pulled epoch, snapshot or purge.
use super::*;
use crate::record::{AttachmentId, FileKey};

/// The selected transition and the revision the user is choosing about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReview {
    pub document: DocumentId,
    pub revision: u64,
    pub sequence: u64,
    pub purge: bool,
}

/// A locally resealed attachment under the new document identity.
pub struct ReviewBlob {
    pub id: [u8; 16],
    pub key: FileKey,
}

/// Result of preparing one source attachment for a review copy.
pub enum ReviewAttachment {
    Resealed(ReviewBlob),
    Omitted(AttachmentOmission),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentOmission {
    Missing,
    Corrupt,
}

#[derive(Debug, PartialEq, Eq)]
pub struct OmittedAttachment {
    /// The stable attachment ID on the original record, not a blob ID.
    pub id: AttachmentId,
    pub reason: AttachmentOmission,
}

pub enum SyncReviewChoice {
    AcceptRemote,
    /// Explicitly authorizes syncing the full visible local state as a new
    /// record, possibly reintroducing text the remote epoch forgot.
    KeepCopy(PreparedReviewCopy),
}

#[derive(Debug)]
pub struct SyncReviewResolution {
    pub copy: Option<DocumentId>,
    pub missing_attachments: u64,
    pub omitted_attachments: Vec<OmittedAttachment>,
    /// The decision committed, but the separate follower transaction failed.
    /// Its rows remain durable. This is not a promise that retrying will fix
    /// the failure, nor an indication that every follower applied when false:
    /// a refused item can be marked Unapplied by a successful transaction.
    pub followers_deferred: bool,
}

fn review_at(db: &Connection, document: DocumentId) -> Result<Option<SyncReview>, Error> {
    let purge = sync_item_v1::Kind::Purge as u8;
    db.query_row(
        &format!(
            "SELECT d.revision,w.seq,w.kind FROM mailbox.waiting w JOIN documents d ON d.id=w.doc
                  WHERE w.doc=?1 AND w.reason={WAIT_REVIEW} AND w.seq IS NOT NULL
                  ORDER BY w.kind<>{purge},w.n LIMIT 1"
        ),
        [document.as_slice()],
        |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, u8>(2)?,
            ))
        },
    )
    .optional()
    .map_err(|_| Error::Database)?
    .map(|(revision, sequence, kind)| {
        Ok(SyncReview {
            document,
            revision: number(revision)?,
            sequence: number(sequence)?,
            purge: kind == purge,
        })
    })
    .transpose()
}

impl SyncStore {
    pub fn sync_review(&self, document: DocumentId) -> Result<Option<SyncReview>, Error> {
        if self.is_local() {
            return Ok(None);
        }
        review_at(&self.store.db, document)
    }

    pub fn sync_reviews(&self) -> Result<Vec<SyncReview>, Error> {
        if self.is_local() {
            return Ok(Vec::new());
        }
        let db = &self.store.db;
        let mut docs = db
            .prepare(&format!(
                "SELECT DISTINCT doc FROM mailbox.waiting WHERE reason={WAIT_REVIEW} ORDER BY doc"
            ))
            .map_err(|_| Error::Database)?;
        let mut rows = docs.query([]).map_err(|_| Error::Database)?;
        let mut reviews = Vec::new();
        while let Some(r) = rows.next().map_err(|_| Error::Database)? {
            if let Some(review) = review_at(db, array(r.get(0).map_err(|_| Error::Database)?)?)? {
                reviews.push(review);
            }
        }
        Ok(reviews)
    }

    /// Resolve only the exact selected transition and local revision. Syncing
    /// the followers is a separate transaction; their rows survive a crash
    /// after this decision commits. The cursor and handled receipts stay put.
    pub fn resolve_sync_review(
        &mut self,
        review: SyncReview,
        choice: SyncReviewChoice,
        amk: &[u8; 32],
        version: u32,
        now: u64,
    ) -> Result<SyncReviewResolution, Error> {
        self.resolve_review_hook(review, choice, (amk, version), now, |_| {})
    }

    pub(super) fn resolve_review_hook(
        &mut self,
        review: SyncReview,
        choice: SyncReviewChoice,
        (amk, version): (&[u8; 32], u32),
        now: u64,
        mut hook: impl FnMut(u8),
    ) -> Result<SyncReviewResolution, Error> {
        let keys = Ring::new(amk, version, &self.keys);
        let parts = (self.store.replica, self.store.budget, self.store.owner);
        let doc = review.document;
        if self.is_local() {
            return Err(Error::StaleRevision);
        }
        hook(0); // All files have been sealed, but nothing is committed.
        let tx = self
            .store
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| Error::Database)?;
        fence(&tx, parts.2, parts.0)?;
        if review_at(&tx, doc)? != Some(review) {
            return Err(Error::StaleRevision);
        }
        let item = queued_row(&tx, "mailbox.waiting", review.sequence, parts.2)?
            .ok_or(Error::InvalidSchema)?;
        let old = tx
            .query_row(
                "SELECT epoch FROM documents WHERE id=?1",
                [doc.as_slice()],
                |r| r.get(0),
            )
            .map_err(|_| Error::Database)
            .and_then(number)?;
        let kind = item.context.kind;
        let bytes = keys.open(&item.context, &item.ciphertext)?;
        let epoch = if review.purge {
            old
        } else {
            item.context.epoch
        };
        if item.context.doc_id != doc
            || if review.purge {
                kind != sync_item_v1::Kind::Purge || !bytes.is_empty()
            } else {
                !matches!(
                    kind,
                    sync_item_v1::Kind::Snapshot | sync_item_v1::Kind::Epoch
                )
            }
        {
            return Err(Error::InvalidDocument);
        }

        tx.execute("DELETE FROM mailbox.outbox_held WHERE item IN (SELECT item FROM mailbox.outbox WHERE doc=?1)", [doc.as_slice()]).map_err(|_| Error::Database)?;
        quarantine(&tx, doc)?;
        if review.purge {
            retire(&tx, doc)?;
            tx.execute("DELETE FROM mailbox.waiting WHERE doc=?1", [doc.as_slice()])
                .map_err(|_| Error::Database)?;
            tx.execute(
                "DELETE FROM mailbox.unverified WHERE doc=?1",
                [doc.as_slice()],
            )
            .map_err(|_| Error::Database)?;
        } else {
            accept_review_epoch(
                &tx,
                &Packet {
                    doc_id: doc,
                    epoch,
                    bytes,
                },
                review.revision,
                parts,
            )?;
            drop_waiting(&tx, review.sequence)?;
            count_for_compaction(&tx, doc, kind, item.ciphertext.len())?;
            // Refused rows are never retried, so snapshot coverage for them
            // must persist here, even if no follower retry runs before a crash.
            if let Some(covers) = item.context.covers_up_to_seq {
                shelve(
                    &tx,
                    &format!("doc=?1 AND epoch<=?2 AND seq<=?3 AND reason={WAIT_UNAPPLIED}"),
                    &[&doc, &epoch.to_be_bytes(), &covers.to_be_bytes()],
                )?;
            }
        }
        let (copy, omitted_attachments) = match choice {
            SyncReviewChoice::AcceptRemote => (None, Vec::new()),
            SyncReviewChoice::KeepCopy(prepared) => {
                if prepared.review != review {
                    return Err(Error::StaleRevision);
                }
                let (copy, omitted) = prepared.publish(&tx, parts, &keys)?;
                (Some(copy), omitted)
            }
        };
        let missing_attachments = omitted_attachments
            .iter()
            .filter(|a| a.reason == AttachmentOmission::Missing)
            .count() as u64;
        tx.execute("DELETE FROM sync_notices WHERE source=?1 AND copy IS NULL AND old_epoch=?2 AND new_epoch<=?3 AND reason BETWEEN 1 AND 6", params![doc.as_slice(), old.to_be_bytes().as_slice(), epoch.to_be_bytes().as_slice()]).map_err(|_| Error::Database)?;
        notice(
            &tx,
            doc,
            copy,
            old,
            epoch,
            (!omitted_attachments.is_empty()).then_some(RecoveryReason::AttachmentsNotCopied),
            &[],
        )?;
        hook(1);
        tx.commit().map_err(|_| Error::Database)?;
        hook(2);

        // Do not return a resolution error after commit. `settle` records
        // bad item content as Unapplied; a failed transaction instead leaves
        // every row as it was. A normal sync retries temporary failures and
        // can report persistent store errors from that follow-up work.
        let followers_deferred = !review.purge
            && (|| {
                let tx = self
                    .store
                    .db
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|_| Error::Database)?;
                fence(&tx, parts.2, parts.0)?;
                settle(&tx, doc, None, parts, &keys, Some(now))?;
                tx.commit().map_err(|_| Error::Database)
            })()
            .is_err();
        Ok(SyncReviewResolution {
            copy,
            missing_attachments,
            omitted_attachments,
            followers_deferred,
        })
    }
}
