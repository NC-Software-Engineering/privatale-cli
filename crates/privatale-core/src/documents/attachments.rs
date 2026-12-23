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
//! Logical attachment metadata only. No blob I/O, fetch, rendering or key generation.
/// Thumbnail defaults shared with host decoders via scripts/web-types.py.
pub const PREVIEW_EDGE: u32 = 160;
pub const PREVIEW_QUALITY_PERCENT: u32 = 72;
pub const PREVIEW_MIMES: &[&str] = &["image/png", "image/jpeg", "image/webp", "image/gif"];
pub const PREVIEW_TYPE: &str = "image/jpeg";
pub const PREVIEW_LIMIT: usize = 65536;

use super::lifecycle::ActivityKind;
use super::*;
use loro::{Container, ContainerTrait, ValueOrContainer};

/// Allocate the random attachment ID once; never reuse it for a new blob/key.
/// Concurrent independent creation of the same ID is a collision, not an update.
pub struct AttachmentSpec {
    pub id: AttachmentId,
    pub blob_id: [u8; 16],
    pub mime: String,
    pub size: u64,
    pub created_at: u64,
    pub caption: String,
    pub file_key: FileKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyFlag {
    HiddenFromAi,
    EncryptedOnly,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Privacy {
    pub hidden_from_ai: bool,
    pub encrypted_only: bool,
}

/// Basename only, on both POSIX and Windows inputs. Never use as an output path.
pub fn attachment_file_name(path: &str) -> Option<String> {
    let base: String = path
        .rsplit(['/', '\\'])
        .next()?
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if base.is_empty() || base == "." || base == ".." {
        None
    } else {
        Some(base)
    }
}

impl Entry {
    fn privacy_value(&self, field: &str) -> Result<bool, Error> {
        let mut present = false;
        for key in self.doc.get_map("registers").keys() {
            if split_register(key.as_str())?.0 == field {
                present = true;
            }
        }
        if present {
            Ok(self.register(field)? == "true")
        } else {
            Ok(false)
        }
    }
    pub fn privacy(&self) -> Result<Privacy, Error> {
        self.ensure_live()?;
        Ok(Privacy {
            hidden_from_ai: self.privacy_value("privacy/hiddenFromAI")?,
            encrypted_only: self.privacy_value("privacy/encryptedOnly")?,
        })
    }
    pub fn set_privacy(&mut self, flag: PrivacyFlag, value: bool) -> Result<(), Error> {
        let field = match flag {
            PrivacyFlag::HiddenFromAi => "privacy/hiddenFromAI",
            PrivacyFlag::EncryptedOnly => "privacy/encryptedOnly",
        };
        self.edit(|entry, clock| {
            entry.write_register(field, clock, if value { "true" } else { "false" })
        })
    }
    /// Policy-checked user plaintext-export seam, NOT a filesystem implementation.
    /// markdown() remains an internal plaintext accessor for encrypted processing.
    pub fn plaintext_export(&self) -> Result<String, Error> {
        if self.kind()? != "entry" || self.privacy()?.encrypted_only {
            return Err(Error::ExportForbidden);
        }
        Ok(self.markdown())
    }
    pub fn add_attachment(&mut self, spec: &AttachmentSpec) -> Result<(), Error> {
        self.add_named_attachment(spec, None)
    }

    pub fn add_named_attachment(
        &mut self,
        spec: &AttachmentSpec,
        file_name: Option<&str>,
    ) -> Result<(), Error> {
        self.add_with_preview(spec, file_name, None)
    }
    /// A bounded JPEG travels inside the encrypted attachment metadata.
    pub fn attachment_preview(&self, id: AttachmentId) -> Result<Option<Vec<u8>>, Error> {
        let Some(node) = self.attachment_node(id)? else {
            return Ok(None);
        };
        if node.get("thumbnail").is_none() {
            return Ok(None);
        }
        let text = scalar(&node, "thumbnail")?;
        if text.len() > 131072 || !text.len().is_multiple_of(2) {
            return Err(Error::InvalidAttachment);
        }
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| {
                u8::from_str_radix(
                    std::str::from_utf8(p).map_err(|_| Error::InvalidAttachment)?,
                    16,
                )
                .map_err(|_| Error::InvalidAttachment)
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
    pub fn add_with_preview(
        &mut self,
        spec: &AttachmentSpec,
        file_name: Option<&str>,
        preview: Option<&[u8]>,
    ) -> Result<(), Error> {
        if preview.is_some_and(|p| p.len() > PREVIEW_LIMIT || !p.starts_with(&[255, 216, 255])) {
            return Err(Error::InvalidAttachment);
        }
        let file_name = file_name.and_then(attachment_file_name);
        self.ensure_live()?;
        if spec.id == [0; 16] || !valid_mime(&spec.mime) {
            return Err(Error::InvalidAttachment);
        }
        if self.attachment(spec.id)?.is_some() {
            return Err(Error::InvalidAttachment);
        }
        self.edit_with_activity(
            Some(ActivityKind::Edit(ReviewTarget::Attachment(spec.id))),
            |entry, clock| {
                let node = entry
                    .doc
                    .get_map("attachments")
                    .insert_container(&hex(&spec.id), LoroMap::new())
                    .map_err(|_| Error::Crdt)?;
                for (key, value) in [
                    ("blobId", hex(&spec.blob_id)),
                    ("mime", spec.mime.clone()),
                    ("size", spec.size.to_string()),
                    ("createdAt", spec.created_at.to_string()),
                    ("fileKey", hex(spec.file_key.as_bytes())),
                ] {
                    node.insert(key, value).map_err(|_| Error::Crdt)?;
                }
                if let Some(p) = preview {
                    node.insert("thumbnail", hex(p)).map_err(|_| Error::Crdt)?;
                }
                if let Some(name) = file_name {
                    node.insert("fileName", name).map_err(|_| Error::Crdt)?;
                }
                entry.write_register(
                    &attachment_field(spec.id, "caption"),
                    clock,
                    &spec.caption,
                )?;
                entry.write_register(&attachment_field(spec.id, "deleted"), clock, "false")
            },
        )
    }
    /// Build a fresh record from the visible state, not the source history.
    /// File I/O, fresh blob keys and identities are supplied by the host.
    pub(crate) fn copy_for_sync_review(
        &self,
        identity: CopyIdentity,
        mut attachments: impl FnMut(&AttachmentMetadata) -> Result<Option<AttachmentSpec>, Error>,
    ) -> Result<Self, Error> {
        let now = identity.created_at;
        let mut copy = Self::create(
            identity.id,
            1,
            self.replica,
            self.budget,
            now,
            &self.entry_date()?,
            &self.markdown(),
        )?;
        self.initialize_copy(&mut copy, identity.source_revision)?;
        copy.edit_at(
            now.checked_mul(1000).ok_or(Error::ClockExhausted)?,
            |copy| {
                for (tag, present) in self.tags()? {
                    copy.set_tag(&tag, present)?;
                }
                self.copy_tag_ids_to(copy)?;
                self.copy_contact_links_to(copy)?;
                let privacy = self.privacy()?;
                copy.set_privacy(PrivacyFlag::HiddenFromAi, privacy.hidden_from_ai)?;
                copy.set_privacy(PrivacyFlag::EncryptedOnly, privacy.encrypted_only)?;
                for m in self.attachments()?.into_values() {
                    if let Some(spec) = attachments(&m)? {
                        copy.add_with_preview(
                            &spec,
                            m.file_name.as_deref(),
                            self.attachment_preview(m.id)?.as_deref(),
                        )?;
                        if m.deleted {
                            let at = self
                                .deletion_time(ReviewTarget::Attachment(m.id))?
                                .unwrap_or(now);
                            copy.remove_attachment(spec.id, at)?;
                        }
                    }
                }
                if self.is_deleted()? {
                    copy.mark_deleted(now)?;
                }
                Ok(())
            },
        )?;
        Ok(copy)
    }
    pub fn set_attachment_caption(&mut self, id: AttachmentId, caption: &str) -> Result<(), Error> {
        self.attachment(id)?.ok_or(Error::NotFound)?;
        self.edit_with_activity(
            Some(ActivityKind::Edit(ReviewTarget::Attachment(id))),
            |entry, clock| entry.write_register(&attachment_field(id, "caption"), clock, caption),
        )
    }
    pub fn remove_attachment(
        &mut self,
        id: AttachmentId,
        deleted_at_unix_seconds: u64,
    ) -> Result<(), Error> {
        let attachment = self.attachment(id)?.ok_or(Error::NotFound)?;
        if attachment.deleted {
            return Ok(());
        }
        self.edit_with_activity(
            Some(ActivityKind::Delete(
                ReviewTarget::Attachment(id),
                deleted_at_unix_seconds,
            )),
            |entry, clock| entry.write_register(&attachment_field(id, "deleted"), clock, "true"),
        )
    }
    pub fn restore_attachment(&mut self, id: AttachmentId) -> Result<(), Error> {
        self.attachment(id)?.ok_or(Error::NotFound)?;
        if self.attachment_review(id)?.is_some() {
            return Err(Error::ReviewRequired);
        }
        self.edit_with_activity(
            Some(ActivityKind::Edit(ReviewTarget::Attachment(id))),
            |entry, clock| entry.write_register(&attachment_field(id, "deleted"), clock, "false"),
        )
    }
    pub fn attachment(&self, id: AttachmentId) -> Result<Option<AttachmentMetadata>, Error> {
        self.ensure_live()?;
        let Some(node) = self.attachment_node(id)? else {
            return Ok(None);
        };
        let file_name = node
            .get("fileName")
            .map(|_| scalar(&node, "fileName"))
            .transpose()?;
        if file_name
            .as_deref()
            .is_some_and(|s| attachment_file_name(s).as_deref() != Some(s))
        {
            return Err(Error::InvalidAttachment);
        }
        Ok(Some(AttachmentMetadata {
            file_name,
            id,
            blob_id: decode_hex(&scalar(&node, "blobId")?)?,
            mime: scalar(&node, "mime")?,
            size: decimal(&scalar(&node, "size")?)?,
            created_at: decimal(&scalar(&node, "createdAt")?)?,
            caption: self.register(&attachment_field(id, "caption"))?,
            file_key: FileKey::new(decode_hex(&scalar(&node, "fileKey")?)?),
            deleted: self.register(&attachment_field(id, "deleted"))? == "true",
        }))
    }
    pub fn attachments(&self) -> Result<BTreeMap<AttachmentId, AttachmentMetadata>, Error> {
        self.ensure_live()?;
        map_entries(&self.doc.get_map("attachments"))?
            .iter()
            .map(|(id, _)| {
                let id = decode_hex(id)?;
                Ok((id, self.attachment(id)?.ok_or(Error::InvalidAttachment)?))
            })
            .collect()
    }
    /// The blob of every attachment, removed ones included, in attachment-id
    /// order: what a purge of this record leaves to delete.
    pub fn attachment_blobs(&self) -> Result<Vec<[u8; 16]>, Error> {
        Ok(self.attachments()?.values().map(|m| m.blob_id).collect())
    }
    pub(super) fn attachment_node(&self, id: AttachmentId) -> Result<Option<LoroMap>, Error> {
        match self.doc.get_map("attachments").get(&hex(&id)) {
            None => Ok(None),
            Some(ValueOrContainer::Container(Container::Map(map))) => Ok(Some(map)),
            _ => Err(Error::InvalidAttachment),
        }
    }
    pub(super) fn validate_attachments(&self) -> Result<(), Error> {
        let mut text_bytes = self.markdown().len();
        for (id, metadata) in self.attachments()? {
            if self
                .attachment_preview(id)?
                .is_some_and(|p| !p.starts_with(&[255, 216, 255]))
            {
                return Err(Error::InvalidAttachment);
            }
            if id == [0; 16] || !valid_mime(&metadata.mime) {
                return Err(Error::InvalidAttachment);
            }
            text_bytes = text_bytes
                .checked_add(metadata.file_name.as_ref().map_or(0, String::len))
                .and_then(|n| n.checked_add(metadata.caption.len()))
                .ok_or(Error::TooLarge)?;
            if text_bytes > self.budget.text_bytes {
                return Err(Error::TooLarge);
            }
        }
        for (key, value) in map_entries(&self.doc.get_map("registers"))? {
            let (field, _) = split_register(&key)?;
            let LoroValue::String(value) = value.get_deep_value() else {
                return Err(Error::InvalidSchema);
            };
            if (field == "privacy/hiddenFromAI" || field == "privacy/encryptedOnly")
                && value.as_str() != "true"
                && value.as_str() != "false"
            {
                return Err(Error::InvalidSchema);
            }
            if let Some(suffix) = field.strip_prefix("attachment/") {
                let (id, name) = suffix.split_once('/').ok_or(Error::InvalidAttachment)?;
                let id = decode_hex(id)?;
                if self.attachment_node(id)?.is_none() {
                    return Err(Error::InvalidAttachment);
                }
                if name == "deleted" && value.as_str() != "true" && value.as_str() != "false" {
                    return Err(Error::InvalidAttachment);
                }
            }
        }
        Ok(())
    }
    pub(super) fn check_attachment_anchors(&self, next: &Self) -> Result<(), Error> {
        self.check_shared_attachment_anchors(next, false)
    }
    pub(super) fn check_shared_attachment_anchors(
        &self,
        next: &Self,
        allow_missing: bool,
    ) -> Result<(), Error> {
        for (id, current) in self.attachments()? {
            let Some(new) = next.attachment(id)? else {
                if allow_missing {
                    continue;
                }
                return Err(Error::InvalidAttachment);
            };
            if current.blob_id != new.blob_id
                || current.file_name != new.file_name
                || current.mime != new.mime
                || current.size != new.size
                || current.created_at != new.created_at
                || current.file_key.as_bytes() != new.file_key.as_bytes()
                || self.attachment_node(id)?.unwrap().id()
                    != next.attachment_node(id)?.unwrap().id()
            {
                return Err(Error::InvalidAttachment);
            }
        }
        Ok(())
    }
}

pub(super) fn attachment_field(id: AttachmentId, field: &str) -> String {
    format!("attachment/{}/{field}", hex(&id))
}
pub(super) fn decode_hex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    if !canonical_hex(text, N * 2) {
        return Err(Error::InvalidAttachment);
    }
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| Error::InvalidAttachment)?;
    }
    Ok(bytes)
}
fn decimal(text: &str) -> Result<u64, Error> {
    let value: u64 = text.parse().map_err(|_| Error::InvalidAttachment)?;
    if value.to_string() != text {
        return Err(Error::InvalidAttachment);
    }
    Ok(value)
}
fn valid_mime(mime: &str) -> bool {
    !mime.is_empty()
        && mime.contains('/')
        && mime.bytes().all(|b| b.is_ascii() && !b.is_ascii_control())
}
