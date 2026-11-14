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

//! One sync round inside the unlocked agent: push the durable outbox, pull and
//! durably receive pages, apply them in order, and fall back to a full
//! checkpoint reset after `cursor_expired` or a purge marker (CONF-06/09).
//! Every server item is verified by the store before it is applied.
use crate::sync_v1::client::{Client, Exchange, PushStatus, SyncError};
use privatale_core::{
    native_store::{
        ApplyResult, Checkpoint, LockedMailbox, MailboxTransport, ResetResult, SyncStore,
    },
    sync_item_v1::Kind,
};
use serde::Serialize;
use std::path::Path;

const PUSH_BATCH: usize = 32;
const PULL_LIMIT: u32 = 128;
const MAX_PAGES: usize = 10_000;

#[derive(Default, Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub pushed: u64,
    pub duplicates: u64,
    /// Items the server refused (purged document, stale epoch, ...). They stay
    /// in the outbox; the next pull may convert them (rebase or conflict copy).
    pub rejected: u64,
    pub received: u64,
    pub applied: u64,
    pub quarantined: u64,
    pub resets: u64,
    pub needs_review: bool,
    pub notices: u64,
    pub cursor: u64,
    pub pending_dependencies: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    Sync(SyncError),
    Store,
    Crypto,
}

impl From<SyncError> for Failure {
    fn from(e: SyncError) -> Self {
        Failure::Sync(e)
    }
}

fn store_err<T>(r: Result<T, privatale_core::native_store::Error>) -> Result<T, Failure> {
    r.map_err(|e| match e {
        privatale_core::native_store::Error::Crypto => Failure::Crypto,
        _ => Failure::Store,
    })
}

pub struct Engine<'a, E: Exchange> {
    pub dir: &'a Path,
    pub owner: [u8; 16],
    pub store: &'a mut SyncStore,
    pub amk: &'a [u8; 32],
    pub client: &'a mut Client<E>,
    pub now: u64,
}

impl<E: Exchange> Engine<'_, E> {
    fn push(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let outbox = store_err(LockedMailbox::open(self.dir, self.owner).and_then(|m| m.outbox()))?;
        for batch in outbox.chunks(PUSH_BATCH) {
            let (outcomes, _) = self.client.push(batch)?;
            let mut stop = false;
            for o in outcomes {
                match (o.status, o.seq) {
                    (PushStatus::Stored, Some(seq)) | (PushStatus::Duplicate, Some(seq)) => {
                        if o.status == PushStatus::Stored {
                            s.pushed += 1;
                        } else {
                            s.duplicates += 1;
                        }
                        store_err(self.store.acknowledge(o.item_id, seq))?;
                    }
                    (PushStatus::NotProcessed, _) => stop = true,
                    _ => {
                        s.rejected += 1;
                        stop = true;
                    }
                }
            }
            if stop {
                break;
            }
        }
        Ok(())
    }

    fn reset(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let cp = self.client.checkpoint()?;
        let items: Vec<_> = cp.snapshots.into_iter().map(|d| d.item).collect();
        let checkpoint = store_err(Checkpoint::open(
            self.owner, cp.covers, &items, self.amk, 1, cp.purged,
        ))?;
        if store_err(
            self.store
                .install_checkpoint(&checkpoint, self.amk, 1, self.now),
        )? == ResetResult::NeedsReview
        {
            s.needs_review = true;
        }
        s.resets += 1;
        Ok(())
    }

    /// Apply received items in sequence; skip only numbers the page attested empty.
    fn drain(&mut self, through: u64, s: &mut Summary) -> Result<(), Failure> {
        loop {
            match store_err(self.store.apply_next(self.amk, 1))? {
                ApplyResult::Applied(_) => s.applied += 1,
                ApplyResult::Quarantined(_) => s.quarantined += 1,
                ApplyResult::PendingDependencies => {
                    s.pending_dependencies = true;
                    return Ok(());
                }
                ApplyResult::Gap => {
                    let before = store_err(self.store.cursor())?;
                    if store_err(self.store.skip_empty(through))? == before {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn pull(&mut self, s: &mut Summary) -> Result<(), Failure> {
        let mut transport = store_err(MailboxTransport::open(self.dir, self.owner))?;
        let mut resets = 0;
        for _ in 0..MAX_PAGES {
            let since = store_err(self.store.cursor())?;
            let page = match self.client.pull(since, PULL_LIMIT) {
                Err(SyncError::CursorExpired { .. }) if resets < 2 => {
                    resets += 1;
                    self.reset(s)?;
                    continue;
                }
                other => other?,
            };
            if page
                .deliveries
                .iter()
                .any(|d| d.item.context.kind == Kind::Purge)
            {
                // A purge marker is attested by the server's checkpoint, which
                // also lets the store retire the document and rescue unsent edits.
                if resets >= 2 {
                    return Err(Failure::Sync(SyncError::Protocol));
                }
                resets += 1;
                self.reset(s)?;
                continue;
            }
            for d in &page.deliveries {
                if store_err(transport.receive(d))? {
                    s.received += 1;
                }
            }
            self.drain(page.next_since, s)?;
            let cursor = store_err(self.store.cursor())?;
            if cursor > 0 && cursor < page.head_seq {
                self.client.ack(cursor)?;
            }
            if !page.more || cursor < page.next_since {
                return Ok(());
            }
        }
        Err(Failure::Sync(SyncError::Protocol))
    }

    /// Push, pull, then push again so work produced by the pull (rebased edits,
    /// conflict copies) is not left behind.
    pub fn round(&mut self) -> Result<Summary, Failure> {
        let mut s = Summary::default();
        self.push(&mut s)?;
        self.pull(&mut s)?;
        self.push(&mut s)?;
        s.notices = store_err(self.store.notices())?.len() as u64;
        s.cursor = store_err(self.store.cursor())?;
        Ok(s)
    }
}
