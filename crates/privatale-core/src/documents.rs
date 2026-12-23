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
//! Experimental P2 entry model, not a stable disk/wire format or sync transport.
//!
//! Edits/imports are staged on a separate Loro instance, validated, then published.
//! Registers use an application Lamport clock and the full device ID as tie-break,
//! independently of Loro's numeric peer tie-break. Unknown containers are retained.
//! No wall-clock conflict ordering, durable sync lifecycle or notification/HTML UI.
use loro::{ExportMode, LoroDoc, LoroMap, LoroValue, VersionVector};
use std::collections::BTreeMap;

pub mod ai_access;
mod projection;
pub use projection::TextAudience;
mod attachments;
pub mod contacts;
pub mod dates;
pub mod finance;
pub mod front_matter;
mod import;
pub use import::{ImportMetadata, ImportOrigin};
pub mod links;
pub mod query;
pub mod search;
pub mod tags;
pub mod tree;
pub use dates::valid_date;
mod epochs;
mod hlc;
mod lifecycle;
pub use crate::record::{AttachmentId, AttachmentMetadata, Budget, DocumentId, FileKey};
pub use attachments::{
    AttachmentSpec, PREVIEW_EDGE, PREVIEW_LIMIT, PREVIEW_MIMES, PREVIEW_QUALITY_PERCENT,
    PREVIEW_TYPE, Privacy, PrivacyFlag, attachment_file_name,
};
pub use epochs::{
    CopyIdentity, EpochRecovery, RecoveryBase, RecoveryNotice, RecoveryReason, TextEdit,
};
pub use hlc::HlcStamp;
pub use lifecycle::{
    PurgeEligibility, PurgeIntent, PurgeNotice, PurgeRecovery, ReviewChoice, ReviewNotice,
    ReviewTarget, ReviewToken, TRASH_RETENTION_SECONDS,
};

/// Supplied by the installation/database identity layer. Never derive peer IDs
/// by truncating a device UUID. Persistence/clone detection belongs to that layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replica {
    pub device_id: [u8; 16],
    pub peer_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    EntropyUnavailable,
    InvalidIdentity,
    InvalidDate,
    InvalidPosition,
    InvalidSchema,
    WrongDocument,
    WrongEpoch,
    NotShallow,
    DocumentPurged,
    StaleReview,
    ReviewRequired,
    InvalidAttachment,
    NotFound,
    ExportForbidden,
    TooLarge,
    ClockExhausted,
    PendingDependencies,
    Crdt,
}

/// Transport metadata must additionally be authenticated with sync-item v1 by
/// the caller. This type alone does not attest authentication or author identity.
#[derive(Clone)]
pub struct Packet {
    pub doc_id: DocumentId,
    pub epoch: u64,
    pub bytes: Vec<u8>,
}

pub struct Entry {
    doc: LoroDoc,
    id: DocumentId,
    epoch: u64,
    replica: Replica,
    budget: Budget,
    created_at: String,
    created_by: String,
    purged: bool,
}

/// No deterministic fallback, including after a partially successful entropy fill.
pub fn random_id(rng: &mut impl rand_core::TryCryptoRng) -> Result<DocumentId, Error> {
    let mut id = [0; 16];
    rng.try_fill_bytes(&mut id)
        .map_err(|_| Error::EntropyUnavailable)?;
    if id == [0; 16] {
        return Err(Error::EntropyUnavailable);
    }
    Ok(id)
}

impl Entry {
    /// Explicit IDs permit deterministic synthetic fixtures. Production callers
    /// must use a CSPRNG and a persistent installation/database identity layer.
    pub fn create(
        id: DocumentId,
        epoch: u64,
        replica: Replica,
        budget: Budget,
        created_at: u64,
        date: &str,
        markdown: &str,
    ) -> Result<Self, Error> {
        check_identity(id, replica)?;
        dates::interval(date)?;
        if markdown.len() > budget.text_bytes {
            return Err(Error::TooLarge);
        }
        let doc = LoroDoc::new();
        doc.set_peer_id(replica.peer_id).map_err(|_| Error::Crdt)?;
        let created_at = created_at.to_string();
        let created_by = hex(&replica.device_id);
        let header = doc.get_map("identity");
        for (key, value) in [
            ("schema", "1".to_owned()),
            ("kind", "entry".to_owned()),
            ("docId", hex(&id)),
            ("epoch", format!("{epoch:016x}")),
            ("createdAt", created_at.clone()),
            ("createdBy", created_by.clone()),
        ] {
            header.insert(key, value).map_err(|_| Error::Crdt)?;
        }
        doc.get_text("text")
            .insert(0, markdown)
            .map_err(|_| Error::Crdt)?;
        let entry = Self {
            doc,
            id,
            epoch,
            replica,
            budget,
            created_at,
            created_by,
            purged: false,
        };
        entry
            .doc
            .get_map("clocks")
            .insert(&entry.created_by, "0000000000000001")
            .map_err(|_| Error::Crdt)?;
        entry.write_register("entryDate", "1", date)?;
        entry.write_register("deleted", "1", "false")?;
        entry.doc.commit();
        entry.validate()?;
        entry.snapshot()?;
        Ok(entry)
    }

    pub fn from_snapshot(packet: &Packet, replica: Replica, budget: Budget) -> Result<Self, Error> {
        check_identity(packet.doc_id, replica)?;
        if packet.bytes.len() > budget.encoded_bytes {
            return Err(Error::TooLarge);
        }
        let doc = LoroDoc::new();
        doc.import(&packet.bytes).map_err(|_| Error::Crdt)?;
        doc.set_peer_id(replica.peer_id).map_err(|_| Error::Crdt)?;
        let created_at = scalar(&doc.get_map("identity"), "createdAt")?;
        let created_by = scalar(&doc.get_map("identity"), "createdBy")?;
        let entry = Self {
            doc,
            id: packet.doc_id,
            epoch: packet.epoch,
            replica,
            budget,
            created_at,
            created_by,
            purged: false,
        };
        entry.validate()?;
        entry.snapshot()?;
        Ok(entry)
    }

    pub fn id(&self) -> DocumentId {
        self.id
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn replica(&self) -> Replica {
        self.replica
    }
    pub fn markdown(&self) -> String {
        self.doc.get_text("text").to_string()
    }
    pub fn created_at(&self) -> &str {
        &self.created_at
    }
    pub fn created_by(&self) -> &str {
        &self.created_by
    }
    /// Legacy snapshots have no kind and are journal entries.
    pub fn kind(&self) -> Result<String, Error> {
        let header = self.doc.get_map("identity");
        if header.get("kind").is_none() {
            return Ok("entry".to_owned());
        }
        let kind = scalar(&header, "kind")?;
        if kind.is_empty() {
            return Err(Error::InvalidSchema);
        }
        Ok(kind)
    }

    pub fn entry_date(&self) -> Result<String, Error> {
        self.register("entryDate")
    }

    /// Module-owned immutable values. Separate keys can arrive in either order.
    pub fn module_values(&self) -> Result<BTreeMap<String, String>, Error> {
        let map = self.doc.get_map("moduleValues");
        map.keys()
            .map(|key| Ok((key.to_string(), scalar(&map, key.as_str())?)))
            .collect()
    }

    pub fn append_module_values(&mut self, fields: &[(&str, &str)]) -> Result<(), Error> {
        self.edit(|candidate, _| {
            let map = candidate.doc.get_map("moduleValues");
            for &(key, value) in fields {
                if key.is_empty() || map.get(key).is_some() {
                    return Err(Error::InvalidSchema);
                }
                map.insert(key, value).map_err(|_| Error::Crdt)?;
            }
            Ok(())
        })
    }

    pub fn tags(&self) -> Result<BTreeMap<String, bool>, Error> {
        let mut tags = BTreeMap::new();
        for key in self.doc.get_map("registers").keys() {
            let (field, _) = split_register(key.as_str())?;
            if let Some(tag) = field.strip_prefix("tag/") {
                tags.insert(tag.to_owned(), self.register(field)? == "true");
            }
        }
        Ok(tags)
    }

    pub fn set_entry_date(&mut self, date: &str) -> Result<(), Error> {
        dates::interval(date)?;
        self.edit(|candidate, clock| candidate.write_register("entryDate", clock, date))
    }

    /// False is a retained tombstone, not physical removal of a tag register.
    pub fn set_tag(&mut self, tag: &str, present: bool) -> Result<(), Error> {
        self.edit(|candidate, clock| {
            candidate.write_register(
                &format!("tag/{tag}"),
                clock,
                if present { "true" } else { "false" },
            )
        })
    }

    /// Positions/counts are Unicode scalar values, never UTF-8 byte offsets or
    /// UTF-16 code units. Markdown is not parsed, repaired or normalized on edit.
    pub fn splice(&mut self, position: usize, delete: usize, insert: &str) -> Result<(), Error> {
        let text = self.markdown();
        let length = text.chars().count();
        let end = position.checked_add(delete).ok_or(Error::InvalidPosition)?;
        if end > length {
            return Err(Error::InvalidPosition);
        }
        let removed: usize = text
            .chars()
            .skip(position)
            .take(delete)
            .map(char::len_utf8)
            .sum();
        if text
            .len()
            .checked_sub(removed)
            .and_then(|n| n.checked_add(insert.len()))
            .is_none_or(|n| n > self.budget.text_bytes)
        {
            return Err(Error::TooLarge);
        }
        self.edit(|candidate, _| {
            let body = candidate.doc.get_text("text");
            if delete != 0 {
                body.delete(position, delete).map_err(|_| Error::Crdt)?;
            }
            if !insert.is_empty() {
                body.insert(position, insert).map_err(|_| Error::Crdt)?;
            }
            Ok(())
        })
    }

    /// Apply an external editor's UTF-8 view as bounded Unicode-scalar CRDT
    /// edits, retaining unchanged character identities. Timeout rolls back the
    /// staged document; it must never degrade to whole-head replacement.
    pub fn update_markdown(&mut self, text: &str) -> Result<(), Error> {
        self.ensure_live()?;
        if text.len() > self.budget.text_bytes {
            return Err(Error::TooLarge);
        }
        if text == self.markdown() {
            return Ok(());
        }
        self.edit(|candidate, _| {
            candidate
                .doc
                .get_text("text")
                .update(
                    text,
                    loro::UpdateOptions {
                        timeout_ms: Some(50.0),
                        use_refined_diff: true,
                    },
                )
                .map_err(|_| Error::TooLarge)
        })
    }

    pub fn version(&self) -> VersionVector {
        self.doc.oplog_vv()
    }
    pub fn snapshot(&self) -> Result<Packet, Error> {
        self.export(ExportMode::Snapshot)
    }
    pub fn changes_since(&self, version: &VersionVector) -> Result<Packet, Error> {
        self.export(ExportMode::updates(version))
    }

    /// Failed or dependency-pending imports leave the entry unchanged. Caller
    /// retains the borrowed packet for durable inbox/retry; this is NOT an ack.
    pub fn apply(&mut self, packet: &Packet) -> Result<(), Error> {
        self.ensure_live()?;
        if packet.doc_id != self.id {
            return Err(Error::WrongDocument);
        }
        if packet.epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        if packet.bytes.len() > self.budget.encoded_bytes {
            return Err(Error::TooLarge);
        }
        let candidate = self.staged()?;
        candidate
            .doc
            .import(&packet.bytes)
            .map_err(|_| Error::Crdt)?;
        candidate.validate()?;
        if candidate.kind()? != self.kind()?
            || candidate.copy_origin()? != self.copy_origin()?
            || candidate.import_origin()? != self.import_origin()?
        {
            return Err(Error::InvalidSchema);
        }
        self.check_attachment_anchors(&candidate)?;
        candidate.snapshot()?;
        *self = candidate;
        Ok(())
    }

    fn export(&self, mode: ExportMode<'_>) -> Result<Packet, Error> {
        self.ensure_live()?;
        let bytes = self.doc.export(mode).map_err(|_| Error::Crdt)?;
        if bytes.len() > self.budget.encoded_bytes {
            return Err(Error::TooLarge);
        }
        Ok(Packet {
            doc_id: self.id,
            epoch: self.epoch,
            bytes,
        })
    }
    fn staged(&self) -> Result<Self, Error> {
        Self::from_snapshot(&self.snapshot()?, self.replica, self.budget)
    }
    fn edit(&mut self, change: impl FnOnce(&Self, &str) -> Result<(), Error>) -> Result<(), Error> {
        self.edit_with_activity(
            Some(lifecycle::ActivityKind::Edit(ReviewTarget::Entry)),
            change,
        )
    }
    fn next_clock(&self) -> Result<String, Error> {
        let mut max = 0;
        for key in self.doc.get_map("clocks").keys() {
            if !canonical_hex(key.as_str(), 32) {
                return Err(Error::InvalidSchema);
            }
            let value = scalar(&self.doc.get_map("clocks"), key.as_str())?;
            if !canonical_hex(&value, 16) {
                return Err(Error::InvalidSchema);
            }
            max = max.max(u64::from_str_radix(&value, 16).map_err(|_| Error::InvalidSchema)?);
        }
        // Retained register ranks also participate: a stale/restored actor clock
        // must never make a causally later metadata edit lose to an old rank.
        for key in self
            .doc
            .get_map("registers")
            .keys()
            .chain(self.doc.get_map("tagReferences").keys())
        {
            let (_, rank) = split_register(key.as_str())?;
            max = max.max(u64::from_str_radix(&rank[..16], 16).map_err(|_| Error::InvalidSchema)?);
        }
        max = max.max(self.activity_clock_max()?);
        max.checked_add(1)
            .map(|n| format!("{n:016x}"))
            .ok_or(Error::ClockExhausted)
    }
    fn write_register(&self, field: &str, clock: &str, value: &str) -> Result<(), Error> {
        // Initial clock is supplied as "1"; all serialized ranks are canonical.
        let clock = u64::from_str_radix(clock, 16).map_err(|_| Error::InvalidSchema)?;
        self.doc
            .get_map("registers")
            .insert(
                &format!("{field}/{clock:016x}/{}", hex(&self.replica.device_id)),
                value,
            )
            .map_err(|_| Error::Crdt)
    }
    fn register(&self, field: &str) -> Result<String, Error> {
        self.optional_register(field)?.ok_or(Error::InvalidSchema)
    }

    fn optional_register(&self, field: &str) -> Result<Option<String>, Error> {
        let map = self.doc.get_map("registers");
        let mut winner: Option<(String, String)> = None;
        for key in map.keys() {
            let (name, rank) = split_register(key.as_str())?;
            if name == field && winner.as_ref().is_none_or(|(old, _)| rank > old.as_str()) {
                winner = Some((rank.to_owned(), scalar(&map, key.as_str())?));
            }
        }
        Ok(winner.map(|(_, value)| value))
    }
    fn validate(&self) -> Result<(), Error> {
        if self
            .doc
            .export_pending_updates()
            .map_err(|_| Error::Crdt)?
            .is_some()
        {
            return Err(Error::PendingDependencies);
        }
        let header = self.doc.get_map("identity");
        if scalar(&header, "schema")? != "1" {
            return Err(Error::InvalidSchema);
        }
        if scalar(&header, "docId")? != hex(&self.id) {
            return Err(Error::WrongDocument);
        }
        if scalar(&header, "epoch")? != format!("{:016x}", self.epoch) {
            return Err(Error::WrongEpoch);
        }
        if scalar(&header, "createdAt")? != self.created_at
            || self
                .created_at
                .parse::<u64>()
                .ok()
                .map(|n| n.to_string())
                .as_deref()
                != Some(self.created_at.as_str())
            || scalar(&header, "createdBy")? != self.created_by
            || !canonical_hex(&self.created_by, 32)
        {
            return Err(Error::InvalidSchema);
        }
        self.copy_origin()?;
        self.import_origin()?;
        if self.markdown().len() > self.budget.text_bytes {
            return Err(Error::TooLarge);
        }
        if self.kind()? == "entry" {
            dates::interval(&self.entry_date()?)?;
            self.journal_parent()?;
            if !matches!(self.register("deleted")?.as_str(), "true" | "false") {
                return Err(Error::InvalidSchema);
            }
        }
        for key in self.doc.get_map("registers").keys() {
            let (field, _) = split_register(key.as_str())?;
            if let Some(meta_key) = field.strip_prefix("meta/")
                && self.is_typed_metadata(&key)
            {
                front_matter::validate_register(
                    meta_key,
                    &scalar(&self.doc.get_map("registers"), key.as_str())?,
                )?;
            }
            if field.starts_with("link/") {
                crate::references::Register::parse(field).map_err(|_| Error::InvalidSchema)?;
            }
            if (field.starts_with("tag/") || field.starts_with("link/"))
                && !matches!(
                    scalar(&self.doc.get_map("registers"), key.as_str())?.as_str(),
                    "true" | "false"
                )
            {
                return Err(Error::InvalidSchema);
            }
        }
        self.tag_references()?;
        self.modified_at()?;
        self.validate_attachments()?;
        self.validate_activity()?;
        // Exhaustion is allowed on read, but prevents any subsequent local edit.
        match self.next_clock() {
            Ok(_) | Err(Error::ClockExhausted) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn scalar(map: &LoroMap, key: &str) -> Result<String, Error> {
    match map.get(key).and_then(|v| v.into_value().ok()) {
        Some(LoroValue::String(value)) => Ok(value.to_string()),
        _ => Err(Error::InvalidSchema),
    }
}
fn map_entries(map: &LoroMap) -> Result<Vec<(String, loro::ValueOrContainer)>, Error> {
    map.keys()
        .map(|key| {
            let value = map.get(key.as_str()).ok_or(Error::InvalidSchema)?;
            Ok((key.to_string(), value))
        })
        .collect()
}
fn split_register(key: &str) -> Result<(&str, &str), Error> {
    let (prefix, actor) = key.rsplit_once('/').ok_or(Error::InvalidSchema)?;
    let (field, clock) = prefix.rsplit_once('/').ok_or(Error::InvalidSchema)?;
    if !canonical_hex(actor, 32) || !canonical_hex(clock, 16) {
        return Err(Error::InvalidSchema);
    }
    Ok((field, &key[field.len() + 1..]))
}
fn canonical_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn check_identity(id: DocumentId, replica: Replica) -> Result<(), Error> {
    if id == [0; 16] || replica.device_id == [0; 16] || replica.peer_id == 0 {
        Err(Error::InvalidIdentity)
    } else {
        Ok(())
    }
}
