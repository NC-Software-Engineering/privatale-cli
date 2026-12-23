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
//! Layout 3 keeps the order and ciphertext hashes of auxiliary rows inside
//! the sealed manifest. The same generation CAS covers all pages and records.
use super::*;

type PageRef = (Id, [u8; 32]);
pub(super) type Directory = BTreeMap<String, Vec<PageRef>>;

impl Ledger {
    pub(super) fn pack(
        &mut self,
        next: &mut Progress,
        updates: &mut Updates,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut directory = Directory::new();
        let mut reserved = BTreeSet::new();
        for (id, _) in self.progress.pages.values().flatten() {
            if updates.contains_key(id) || !reserved.insert(*id) {
                return Err(Error::InvalidSchema);
            }
        }
        let mut store_page = |ledger: &mut Self,
                              section: &str,
                              idx: usize,
                              unchanged: bool,
                              encode: &dyn Fn() -> serde_json::Result<Vec<u8>>|
         -> Result<PageRef, Error> {
            let previous = ledger
                .progress
                .pages
                .get(section)
                .and_then(|v| v.get(idx))
                .copied();
            if let Some(page) = previous
                && unchanged
            {
                return Ok(page);
            }
            let id = if let Some((id, _)) = previous {
                id
            } else {
                let id = ledger.random()?;
                if !reserved.insert(id)
                    || updates.contains_key(&id)
                    || next.digests.iter().any(|d| d.0 == id)
                {
                    return Err(Error::InvalidIdentity);
                }
                id
            };
            let data = Zeroizing::new(encode().map_err(|_| Error::InvalidSchema)?);
            let sealed = ledger.seal(id, &data)?;
            let digest = crate::sha256(&sealed);
            updates.insert(id, Some(sealed));
            Ok((id, digest))
        };
        macro_rules! pages {
            ($field:ident,$size:literal) => {{
                let mut refs = Vec::new();
                for (idx, chunk) in next.$field.chunks($size).enumerate() {
                    let start = idx * $size;
                    let unchanged = self.progress.$field.get(start..start + chunk.len())
                        == Some(chunk)
                        && self.progress.$field.len().saturating_sub(start).min($size)
                            == chunk.len();
                    refs.push(store_page(
                        self,
                        stringify!($field),
                        idx,
                        unchanged,
                        &|| serde_json::to_vec(chunk),
                    )?);
                }
                if !refs.is_empty() {
                    directory.insert(stringify!($field).to_owned(), refs);
                }
            }};
        }
        pages!(digests, 128);
        pages!(changes, 128);
        pages!(uploads, 16);
        pages!(pending, 16);
        pages!(reviews, 16);
        pages!(quarantine, 16);
        pages!(provisional, 16);
        pages!(snapshots, 16);
        // A FIFO can grow at the tail and shrink at the head in the same
        // transaction. Preserve page boundaries when the first item moves.
        // Equality of the complete slice is required to reuse a sealed row.
        macro_rules! fifo {
            ($name:literal,$offset:ident,$old:expr,$new:expr,$key:expr) => {{
                let old = $old;
                let new = $new;
                let head = self.progress.$offset as usize;
                let key = $key;
                let removed = new
                    .first()
                    .and_then(|first| old.iter().position(|v| key(v) == key(first)))
                    .unwrap_or(0);
                let skipped = (head + removed) / 16;
                let offset = if new.is_empty() {
                    0
                } else {
                    (head + removed) % 16
                };
                next.$offset = offset as u32;
                let mut refs = Vec::new();
                let mut start = 0;
                while start < new.len() {
                    let idx = skipped + refs.len();
                    let end = (start + 16).min(new.len());
                    let end = if start == 0 {
                        end.min(16 - offset)
                    } else {
                        end
                    };
                    let chunk = &new[start..end];
                    let a = (idx * 16).saturating_sub(head);
                    let b = ((idx + 1) * 16 - head).min(old.len());
                    let same = self.progress.layout == LAYOUT && old.get(a..b) == Some(chunk);
                    refs.push(store_page(self, $name, idx, same, &|| {
                        serde_json::to_vec(chunk)
                    })?);
                    start = end;
                }
                if !refs.is_empty() {
                    directory.insert($name.into(), refs);
                }
            }};
        }
        let old = self.progress.queue.clone();
        fifo!("queue", queue_offset, old, &next.queue, |q: &Rc<Queued>| q
            .item
            .context
            .item_id);
        let old: Vec<_> = self
            .progress
            .inbox
            .iter()
            .map(|(&seq, d)| (seq, d.clone()))
            .collect();
        let new: Vec<_> = next
            .inbox
            .iter()
            .map(|(&seq, d)| (seq, d.clone()))
            .collect();
        fifo!("inbox", inbox_offset, old, new, |v: &(
            u64,
            Rc<Delivery>
        )| v.0);
        let live: BTreeSet<_> = directory.values().flatten().map(|row| row.0).collect();
        for (id, _) in self.progress.pages.values().flatten() {
            if !live.contains(id) {
                updates.insert(*id, None);
            }
        }
        next.pages = directory;
        macro_rules! encode_manifest {
            ($($field:ident),*)=>{{
                $(let $field=std::mem::take(&mut next.$field);)*
                let bytes=serde_json::to_vec(next);
                $(next.$field=$field;)*
                bytes.map(Zeroizing::new).map_err(|_|Error::InvalidSchema)
            }};
        }
        encode_manifest!(
            digests,
            changes,
            queue,
            uploads,
            pending,
            reviews,
            quarantine,
            provisional,
            snapshots,
            inbox
        )
    }
    pub(super) fn unpack(&self, p: &mut Progress, rows: &mut Rows) -> Result<(), Error> {
        if !p.digests.is_empty()
            || !p.changes.is_empty()
            || !p.queue.is_empty()
            || !p.uploads.is_empty()
            || !p.pending.is_empty()
            || !p.reviews.is_empty()
            || !p.quarantine.is_empty()
            || !p.provisional.is_empty()
            || !p.snapshots.is_empty()
            || !p.inbox.is_empty()
        {
            return Err(Error::InvalidSchema);
        }
        for (name, pages) in &p.pages {
            for &(id, hash) in pages {
                let sealed = rows.remove(&id).ok_or(Error::InvalidSchema)?;
                if crate::sha256(&sealed) != hash {
                    return Err(Error::Crypto);
                }
                let data = self.unseal(id, &sealed)?;
                macro_rules! append {
                    ($field:ident) => {
                        p.$field.append(
                            &mut serde_json::from_slice(&data).map_err(|_| Error::InvalidSchema)?,
                        )
                    };
                }
                match name.as_str() {
                    "digests" => append!(digests),
                    "changes" => append!(changes),
                    "queue" => append!(queue),
                    "uploads" => append!(uploads),
                    "pending" => append!(pending),
                    "reviews" => append!(reviews),
                    "quarantine" => append!(quarantine),
                    "provisional" => append!(provisional),
                    "snapshots" => append!(snapshots),
                    "inbox" => {
                        let batch: Vec<(u64, Delivery)> =
                            serde_json::from_slice(&data).map_err(|_| Error::InvalidSchema)?;
                        for (seq, d) in batch {
                            if d.seq != seq || p.inbox.insert(seq, Rc::new(d)).is_some() {
                                return Err(Error::InvalidSchema);
                            }
                        }
                    }
                    _ => return Err(Error::InvalidSchema),
                }
            }
        }
        Ok(())
    }
}
