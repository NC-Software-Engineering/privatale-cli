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
//! Canonical document addresses, reference registers and internal Markdown destinations.
use crate::{record::DocumentId, stream_v1};
use std::fmt;
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MissingPart,
    UnknownModule,
    InvalidId,
    InvalidField,
    FieldForbidden,
}

pub(crate) fn parse_id(text: &str) -> Result<DocumentId, Error> {
    if text.is_empty() {
        return Err(Error::MissingPart);
    }
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::InvalidId);
    }
    let id = u128::from_str_radix(text, 16).map_err(|_| Error::InvalidId)?;
    if id == 0 {
        return Err(Error::InvalidId);
    }
    Ok(id.to_be_bytes())
}

/// Historical membership register names are links only in the contacts stream.
pub fn legacy_contact_tag(name: &str) -> Option<DocumentId> {
    parse_id(name.strip_prefix("contact-")?).ok()
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Document {
    module: &'static str,
    id: DocumentId,
}

#[cfg(feature = "documents")]
impl serde::Serialize for Document {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.markdown())
    }
}
impl Document {
    pub fn new(module: &str, id: DocumentId) -> Result<Self, Error> {
        if module.is_empty() {
            return Err(Error::MissingPart);
        }
        let module = stream_v1::document_modules()
            .find(|&label| label == module)
            .ok_or(Error::UnknownModule)?;
        if id == [0; 16] {
            return Err(Error::InvalidId);
        }
        Ok(Self { module, id })
    }
    pub fn module(self) -> &'static str {
        self.module
    }
    pub fn id(self) -> DocumentId {
        self.id
    }

    /// Other schemes, including same-document attachments, keep their own handling.
    pub fn parse_markdown(destination: &str) -> Result<Option<Self>, Error> {
        destination
            .strip_prefix("privatale:")
            .map(str::parse)
            .transpose()
    }
    pub fn markdown(self) -> String {
        format!("privatale:{self}")
    }
}

impl FromStr for Document {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Error> {
        if text.contains('#') {
            return Err(Error::FieldForbidden);
        }
        let (module, id) = text.split_once('/').ok_or(Error::MissingPart)?;
        Self::new(module, parse_id(id)?)
    }
}
impl fmt::Display for Document {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{:032x}", self.module, u128::from_be_bytes(self.id))
    }
}

/// Older journal entries omit the parent register. Moving to the root writes
/// an empty value so the operation participates in LWW ordering.
pub(crate) const PARENT: &str = "parent";

pub(crate) fn parent_value(id: Option<DocumentId>) -> Result<String, Error> {
    id.map(|id| Document::new(stream_v1::JOURNAL, id).map(|d| d.to_string()))
        .transpose()
        .map(Option::unwrap_or_default)
}
pub(crate) fn parse_parent(value: &str) -> Result<Option<DocumentId>, Error> {
    if value.is_empty() {
        return Ok(None);
    }
    let doc: Document = value.parse()?;
    if doc.module() != stream_v1::JOURNAL {
        return Err(Error::UnknownModule);
    }
    Ok(Some(doc.id()))
}

/// A field is an opaque name within the addressed document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference<'a> {
    pub document: Document,
    field: Option<&'a str>,
}
impl<'a> Reference<'a> {
    pub fn new(document: Document, field: Option<&'a str>) -> Result<Self, Error> {
        if let Some(name) = field {
            if name.split('/').any(str::is_empty) {
                return Err(Error::MissingPart);
            }
            if name
                .chars()
                .any(|c| c == '#' || c.is_whitespace() || c.is_control())
            {
                return Err(Error::InvalidField);
            }
        }
        Ok(Self { document, field })
    }
    pub fn field(&self) -> Option<&'a str> {
        self.field
    }
    pub fn parse(text: &'a str) -> Result<Self, Error> {
        let (address, field) = text
            .split_once('#')
            .map_or((text, None), |(a, f)| (a, Some(f)));
        Self::new(address.parse()?, field)
    }
}
impl fmt::Display for Reference<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.document.fmt(f)?;
        if let Some(field) = self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Register {
    Tag(DocumentId),
    Link(Document),
}
impl Register {
    /// Call on reference-schema registers. Legacy tag names use the legacy schema.
    pub fn parse(name: &str) -> Result<Option<Self>, Error> {
        if let Some(id) = name.strip_prefix("tag/") {
            return Ok(Some(Self::Tag(parse_id(id)?)));
        }
        name.strip_prefix("link/")
            .map(|text| text.parse().map(Self::Link))
            .transpose()
    }
    pub fn target(self) -> Result<Document, Error> {
        match self {
            Self::Tag(id) => Document::new(stream_v1::TAGS, id),
            Self::Link(doc) => Ok(doc),
        }
    }
    pub fn name(self) -> Result<String, Error> {
        let doc = self.target()?;
        Ok(match self {
            Self::Tag(id) => format!("tag/{:032x}", u128::from_be_bytes(id)),
            Self::Link(_) => format!("link/{doc}"),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetState {
    Active,
    Trashed,
    Purged,
    Unknown,
}
impl TargetState {
    /// A durable retirement marker takes precedence over any leftover snapshot.
    pub fn from_local(deleted: Option<bool>, retired: bool) -> Self {
        match (retired, deleted) {
            (true, _) => Self::Purged,
            (false, Some(true)) => Self::Trashed,
            (false, Some(false)) => Self::Active,
            (false, None) => Self::Unknown,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Trashed => "trashed",
            Self::Purged => "purged",
            Self::Unknown => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn round_trips_every_registered_stream_and_context() {
        let id = parse_id(ID).unwrap();
        for module in stream_v1::document_modules() {
            let doc = Document::new(module, id).unwrap();
            assert_eq!(doc.to_string(), format!("{module}/{ID}"));
            for field in [None, Some("entryDate"), Some("meta/дата")] {
                let r = Reference::new(doc, field).unwrap();
                assert_eq!(Reference::parse(&r.to_string()).unwrap(), r);
                assert_eq!(r.field(), field);
            }
            assert_eq!(Document::parse_markdown(&doc.markdown()), Ok(Some(doc)));
            let link = Register::Link(doc);
            assert_eq!(Register::parse(&link.name().unwrap()), Ok(Some(link)));
            assert_eq!(link.target(), Ok(doc));
        }
        let tag = Register::Tag(id);
        assert_eq!(tag.name().unwrap(), format!("tag/{ID}"));
        assert_eq!(Register::parse(&tag.name().unwrap()), Ok(Some(tag)));
        assert_eq!(tag.target().unwrap().module(), stream_v1::TAGS);
    }

    #[test]
    fn rejects_invalid_addresses_and_leaves_other_namespaces_alone() {
        let doc = format!("journal/{ID}");
        for (text, error) in [
            ("".to_owned(), Error::MissingPart),
            (format!("/{ID}"), Error::MissingPart),
            ("journal/".into(), Error::MissingPart),
            (format!("bad/{ID}"), Error::UnknownModule),
            (
                "journal/00000000000000000000000000000000".into(),
                Error::InvalidId,
            ),
            (format!("journal/{}", ID.to_uppercase()), Error::InvalidId),
            ("journal/0123".into(), Error::InvalidId),
            (format!("{doc}/x"), Error::InvalidId),
            (format!("{doc}#"), Error::MissingPart),
            (format!("{doc}#meta//x"), Error::MissingPart),
            (format!("{doc}#x#y"), Error::InvalidField),
            (format!("{doc}#x y"), Error::InvalidField),
        ] {
            assert_eq!(Reference::parse(&text), Err(error));
        }
        for suffix in ["#", "#x", "#^block"] {
            assert_eq!(
                Document::parse_markdown(&format!("privatale:{doc}{suffix}")),
                Err(Error::FieldForbidden)
            );
            assert_eq!(
                Register::parse(&format!("link/{doc}{suffix}")),
                Err(Error::FieldForbidden)
            );
        }
        for other in ["meta/note", "parent", "copyOf", "app/a/link/b", "tags/id"] {
            assert_eq!(Register::parse(other), Ok(None));
        }
        assert_eq!(Register::parse("tag/"), Err(Error::MissingPart));
        assert_eq!(Register::parse("tag/name"), Err(Error::InvalidId));
        assert_eq!(Register::parse("link/unknown/00"), Err(Error::InvalidId));
        assert_eq!(
            Document::parse_markdown(&format!("attachment:{ID}")),
            Ok(None)
        );
        assert_eq!(Document::parse_markdown("https://example.com"), Ok(None));
    }
}
