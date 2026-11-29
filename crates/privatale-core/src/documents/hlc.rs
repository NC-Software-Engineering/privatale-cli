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
//! HLC is display metadata only; never a CRDT merge or retention clock.
use super::*;

/// Unix milliseconds plus a logical counter. A future wall clock can make the
/// displayed time inaccurate, but cannot make text/register edits win.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct HlcStamp {
    pub physical_ms: u64,
    pub logical: u64,
}
impl HlcStamp {
    /// Caller supplies time; there is no OS-clock or entropy fallback.
    pub fn tick(self, now_ms: u64) -> Result<Self, Error> {
        if now_ms > self.physical_ms {
            return Ok(Self {
                physical_ms: now_ms,
                logical: 0,
            });
        }
        if let Some(logical) = self.logical.checked_add(1) {
            return Ok(Self { logical, ..self });
        }
        Ok(Self {
            physical_ms: self
                .physical_ms
                .checked_add(1)
                .ok_or(Error::ClockExhausted)?,
            logical: 0,
        })
    }
    pub fn observe(self, remote: Self, now_ms: u64) -> Result<Self, Error> {
        self.max(remote).tick(now_ms)
    }
}
impl Entry {
    pub fn modified_at(&self) -> Result<Option<HlcStamp>, Error> {
        self.ensure_live()?;
        let map = self.doc.get_map("modifiedHlc");
        let mut latest = None;
        for key in map.keys() {
            if !canonical_hex(key.as_str(), 32) || key.as_str() == hex(&[0; 16]) {
                return Err(Error::InvalidSchema);
            }
            let value = scalar(&map, key.as_str())?;
            if !canonical_hex(&value, 32) {
                return Err(Error::InvalidSchema);
            }
            let stamp = HlcStamp {
                physical_ms: u64::from_str_radix(&value[..16], 16)
                    .map_err(|_| Error::InvalidSchema)?,
                logical: u64::from_str_radix(&value[16..], 16).map_err(|_| Error::InvalidSchema)?,
            };
            latest = Some(latest.map_or(stamp, |old: HlcStamp| old.max(stamp)));
        }
        Ok(latest)
    }
    /// Atomic logical user action + display clock. Legacy unstamped APIs stay
    /// usable, but new clients should group a user action through this helper.
    pub fn edit_at(
        &mut self,
        now_ms: u64,
        edit: impl FnOnce(&mut Entry) -> Result<(), Error>,
    ) -> Result<HlcStamp, Error> {
        let mut staged = self.staged()?;
        edit(&mut staged)?;
        if staged.id != self.id || staged.epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        staged.ensure_live()?;
        let stamp = staged.modified_at()?.unwrap_or_default().tick(now_ms)?;
        staged
            .doc
            .get_map("modifiedHlc")
            .insert(
                &hex(&staged.replica.device_id),
                format!("{:016x}{:016x}", stamp.physical_ms, stamp.logical),
            )
            .map_err(|_| Error::Crdt)?;
        staged.doc.commit();
        staged.validate()?;
        staged.snapshot()?;
        self.check_attachment_anchors(&staged)?;
        *self = staged;
        Ok(stamp)
    }
}
