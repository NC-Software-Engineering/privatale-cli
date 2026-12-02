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
//! Internal link destinations for journal consumers and Markdown interchange.
use crate::{
    markdown::{Element, LinkTarget, Markdown, Node},
    references::Document,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::{DocumentId, Entry, Error, scalar, split_register};
use crate::references::{self, Register};
use crate::stream_v1::CONTACTS;

fn legacy_contact(field: &str) -> Option<DocumentId> {
    references::legacy_contact_tag(field.strip_prefix("tag/")?)
}

fn contact_register(id: DocumentId) -> Result<String, Error> {
    Register::Link(Document::new(CONTACTS, id).map_err(|_| Error::InvalidSchema)?)
        .name()
        .map_err(|_| Error::InvalidSchema)
}

impl Entry {
    pub fn outgoing_links(&self) -> Result<BTreeSet<Document>, Error> {
        self.outgoing_links_in(false)
    }

    pub(crate) fn outgoing_links_in(&self, contacts: bool) -> Result<BTreeSet<Document>, Error> {
        let mut links: BTreeSet<_> = targets(&self.markdown()).into_iter().collect();
        let registers = self.doc.get_map("registers");
        let mut winners = BTreeMap::new();
        for key in registers.keys() {
            let (field, rank) = split_register(&key)?;
            let target = if contacts && let Some(id) = legacy_contact(field) {
                Some(Document::new(CONTACTS, id).map_err(|_| Error::InvalidSchema)?)
            } else if field.starts_with("link/") {
                match Register::parse(field).map_err(|_| Error::InvalidSchema)? {
                    Some(Register::Link(doc)) => Some(doc),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(doc) = target {
                let item = winners.entry(doc).or_insert((String::new(), false));
                if rank > item.0.as_str() {
                    *item = (rank.to_string(), scalar(&registers, &key)? == "true")
                }
            }
        }
        links.extend(
            winners
                .into_iter()
                .filter_map(|(doc, (_, present))| present.then_some(doc)),
        );
        Ok(links)
    }

    pub fn set_contact_link(&mut self, target: DocumentId, present: bool) -> Result<(), Error> {
        let field = contact_register(target)?;
        self.edit(|e, clock| {
            e.write_register(&field, clock, if present { "true" } else { "false" })
        })
    }

    /// During a bounded outbox backlog (or a read-only open), both spellings
    /// can coexist. Compare the original operation ranks, including unlinks.
    pub fn contact_links(&self) -> Result<BTreeSet<DocumentId>, Error> {
        let mut winners = BTreeMap::new();
        let registers = self.doc.get_map("registers");
        for key in registers.keys() {
            let (field, rank) = split_register(&key)?;
            let id = if let Some(id) = legacy_contact(field) {
                id
            } else if field.starts_with("link/") {
                match Register::parse(field).map_err(|_| Error::InvalidSchema)? {
                    Some(Register::Link(doc)) if doc.module() == CONTACTS => doc.id(),
                    _ => continue,
                }
            } else {
                continue;
            };
            let present = scalar(&registers, &key)? == "true";
            let winner = winners.entry(id).or_insert((String::new(), false));
            if rank > winner.0.as_str() {
                *winner = (rank.to_owned(), present);
            }
        }
        Ok(winners
            .into_iter()
            .filter_map(|(id, (_, present))| present.then_some(id))
            .collect())
    }

    #[cfg(all(
        feature = "native-store",
        any(target_os = "linux", target_os = "android")
    ))]
    pub(crate) fn has_legacy_contact_links(&self) -> Result<bool, Error> {
        for key in self.doc.get_map("registers").keys() {
            if legacy_contact(split_register(&key)?.0).is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(all(
        feature = "native-store",
        any(target_os = "linux", target_os = "android")
    ))]
    pub(crate) fn migrate_contact_links(&mut self) -> Result<(), Error> {
        self.edit_with_activity(None, |e, _| {
            let registers = e.doc.get_map("registers");
            for key in registers.keys().collect::<Vec<_>>() {
                let (field, rank) = split_register(&key)?;
                let Some(id) = legacy_contact(field) else {
                    continue;
                };
                let name = contact_register(id)?;
                registers
                    .insert(&format!("{name}/{rank}"), scalar(&registers, &key)?)
                    .map_err(|_| Error::Crdt)?;
                registers.delete(&key).map_err(|_| Error::Crdt)?;
            }
            Ok(())
        })
    }

    /// Keep the last operation per canonical link, including a removed link.
    pub(super) fn copy_contact_links_to(&self, target: &mut Self) -> Result<(), Error> {
        let registers = self.doc.get_map("registers");
        let mut latest = BTreeMap::new();
        for key in registers.keys() {
            let (field, rank) = split_register(&key)?;
            if field.starts_with("link/contacts/")
                && latest
                    .get(field)
                    .is_none_or(|old: &String| rank > old.as_str())
            {
                latest.insert(field.to_owned(), rank.to_owned());
            }
        }
        // A pending forget can have captured the old spelling before this
        // device migrated. Remove only operations actually migrated here.
        let dest = target.doc.get_map("registers");
        let mut obsolete = Vec::new();
        for key in dest.keys() {
            let (field, rank) = split_register(&key)?;
            if let Some(id) = legacy_contact(field)
                && registers.get(&key).is_none()
                && registers
                    .get(&format!("{}/{rank}", contact_register(id)?))
                    .is_some()
            {
                obsolete.push(key);
            }
        }
        if !obsolete.is_empty() {
            target.edit_with_activity(None, |e, _| {
                let map = e.doc.get_map("registers");
                for key in obsolete {
                    map.delete(&key).map_err(|_| Error::Crdt)?;
                }
                Ok(())
            })?;
        }
        for (field, rank) in latest {
            let key = format!("{field}/{rank}");
            if target.doc.get_map("registers").get(&key).is_none() {
                target.edit(|e, _| {
                    e.doc
                        .get_map("registers")
                        .insert(&key, scalar(&registers, &key)?)
                        .map_err(|_| Error::Crdt)
                })?;
            }
        }
        Ok(())
    }
}

/// Unique targets in their first appearance order, including reference-style links.
pub fn targets(source: &str) -> Vec<Document> {
    let mut seen = BTreeSet::new();
    Markdown::new(source)
        .iter_nodes()
        .filter_map(|node| match node {
            Node::Open(Element::Link(LinkTarget::Internal(doc))) if seen.insert(doc) => Some(doc),
            _ => None,
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum PathError {
    NotRelative,
    DuplicateDocument,
    DuplicatePath,
}

/// Destinations relative to one source file, supplied by the import/export planner.
/// Mapping is lexical and never opens files. Paths can include ../ between folders.
#[derive(Default)]
pub struct LinkPaths {
    paths: BTreeMap<Document, String>,
    documents: BTreeMap<String, Document>,
}

impl LinkPaths {
    pub fn new(entries: impl IntoIterator<Item = (Document, String)>) -> Result<Self, PathError> {
        let mut table = Self::default();
        for (doc, path) in entries {
            if path.is_empty()
                || path.starts_with('/')
                || path.contains([':', '#', '?', '\\'])
                || path.chars().any(char::is_control)
            {
                return Err(PathError::NotRelative);
            }
            if table.documents.insert(path.clone(), doc).is_some() {
                return Err(PathError::DuplicatePath);
            }
            if table.paths.insert(doc, path).is_some() {
                return Err(PathError::DuplicateDocument);
            }
        }
        Ok(table)
    }

    /// Convert a parsed link destination. Leave unmapped and external URLs verbatim.
    pub fn export<'a>(&'a self, destination: &'a str) -> &'a str {
        Document::parse_markdown(destination)
            .ok()
            .flatten()
            .and_then(|doc| self.paths.get(&doc))
            .map_or(destination, String::as_str)
    }

    pub fn import<'a>(&self, destination: &'a str) -> Cow<'a, str> {
        match self.documents.get(destination) {
            Some(doc) => Cow::Owned(doc.markdown()),
            None => Cow::Borrowed(destination),
        }
    }
}
