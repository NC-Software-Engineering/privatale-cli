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
//! Owner-local tag identities and the replicated catalogue projection.
use super::{DocumentId, Entry, Error};
use std::collections::{BTreeMap, BTreeSet};

pub fn name_key(name: &str) -> Result<String, Error> {
    if name.len() > 1024 || name.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return Err(Error::InvalidSchema);
    }
    let key = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if key.is_empty() {
        return Err(Error::InvalidSchema);
    }
    Ok(key)
}

#[derive(Clone, Debug)]
pub struct Tag {
    pub name: String,
    pub parent: Option<DocumentId>,
    pub alias_of: Option<DocumentId>,
}

fn read_id(value: &str) -> Result<Option<DocumentId>, Error> {
    if value.is_empty() {
        return Ok(None);
    }
    if !super::canonical_hex(value, 32) {
        return Err(Error::InvalidSchema);
    }
    let mut id = [0; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[2 * i..2 * i + 2], 16).map_err(|_| Error::InvalidSchema)?;
    }
    Ok(Some(id))
}

/// ID references live in a separate map so an old name consisting of 32 hex
/// digits can never be mistaken for an ID, even in a late incoming change.
impl Entry {
    pub fn tag_references(&self) -> Result<BTreeMap<DocumentId, (String, bool)>, Error> {
        use crate::references::Register;
        let map = self.doc.get_map("tagReferences");
        let mut refs = BTreeMap::<DocumentId, (String, bool)>::new();
        for key in map.keys() {
            let (field, rank) = super::split_register(&key)?;
            let Some(Register::Tag(id)) =
                Register::parse(field).map_err(|_| Error::InvalidSchema)?
            else {
                return Err(Error::InvalidSchema);
            };
            let present = match super::scalar(&map, &key)?.as_str() {
                "true" => true,
                "false" => false,
                _ => return Err(Error::InvalidSchema),
            };
            if refs.get(&id).is_none_or(|(old, _)| rank > old.as_str()) {
                refs.insert(id, (rank.to_owned(), present));
            }
        }
        Ok(refs)
    }

    pub fn set_tag_id(&mut self, id: DocumentId, present: bool) -> Result<(), Error> {
        let field = crate::references::Register::Tag(id)
            .name()
            .map_err(|_| Error::InvalidSchema)?;
        self.edit(|e, clock| {
            e.doc
                .get_map("tagReferences")
                .insert(
                    &format!("{field}/{clock}/{}", super::hex(&e.replica.device_id)),
                    if present { "true" } else { "false" },
                )
                .map_err(|_| Error::Crdt)
        })
    }

    /// Move observed legacy operations, preserving their original LWW ranks.
    /// Concurrent old-client operations survive the deletion and are migrated
    /// on the next pull. Migration itself is not a user edit or trash conflict.
    pub fn migrate_tag_names(&mut self, ids: &BTreeMap<String, DocumentId>) -> Result<(), Error> {
        self.edit_with_activity(None, |e, _| {
            let old = e.doc.get_map("registers");
            let refs = e.doc.get_map("tagReferences");
            for key in old.keys().collect::<Vec<_>>() {
                let (field, rank) = super::split_register(&key)?;
                let Some(name) = field.strip_prefix("tag/") else {
                    continue;
                };
                let Some(id) = ids.get(name) else { continue };
                let target = crate::references::Register::Tag(*id)
                    .name()
                    .map_err(|_| Error::InvalidSchema)?;
                refs.insert(&format!("{target}/{rank}"), super::scalar(&old, &key)?)
                    .map_err(|_| Error::Crdt)?;
                old.delete(&key).map_err(|_| Error::Crdt)?;
            }
            Ok(())
        })
    }

    pub(super) fn copy_tag_ids_to(&self, target: &mut Self) -> Result<(), Error> {
        let existing = target.tag_references()?;
        for (id, value) in self.tag_references()? {
            if existing.get(&id) == Some(&value) {
                continue;
            }
            // Ranks also order competing membership operations across aliases.
            let (rank, present) = value;
            let name = crate::references::Register::Tag(id)
                .name()
                .map_err(|_| Error::InvalidSchema)?;
            target.edit(|entry, _| {
                entry
                    .doc
                    .get_map("tagReferences")
                    .insert(
                        &format!("{name}/{rank}"),
                        if present { "true" } else { "false" },
                    )
                    .map_err(|_| Error::Crdt)
            })?;
        }
        Ok(())
    }
}

impl Tag {
    pub fn read(entry: &Entry) -> Result<Self, Error> {
        let name = entry.register("tagName")?;
        name_key(&name)?;
        let parent = read_id(&entry.register("tagParent")?)?;
        let alias_of = read_id(&entry.register("aliasOf")?)?;
        if alias_of.is_some_and(|id| id >= entry.id()) {
            return Err(Error::InvalidSchema);
        }
        Ok(Self {
            name,
            parent,
            alias_of,
        })
    }
    pub fn initialize(
        entry: &mut Entry,
        name: &str,
        parent: Option<DocumentId>,
    ) -> Result<(), Error> {
        let key = name_key(name)?;
        entry.edit(|e, clock| {
            e.write_register("tagName", clock, &key)?;
            e.write_register(
                "tagParent",
                clock,
                &parent.map(|id| super::hex(&id)).unwrap_or_default(),
            )?;
            e.write_register("aliasOf", clock, "")
        })
    }
    pub fn rename(entry: &mut Entry, name: &str) -> Result<(), Error> {
        let key = name_key(name)?;
        entry.edit(|e, clock| e.write_register("tagName", clock, &key))
    }
    pub fn move_to(entry: &mut Entry, parent: Option<DocumentId>) -> Result<(), Error> {
        entry.edit(|e, clock| {
            e.write_register(
                "tagParent",
                clock,
                &parent.map(|id| super::hex(&id)).unwrap_or_default(),
            )
        })
    }
    pub fn alias(entry: &mut Entry, winner: DocumentId) -> Result<(), Error> {
        if winner >= entry.id() {
            return Err(Error::InvalidSchema);
        }
        entry.edit(|e, clock| e.write_register("aliasOf", clock, &super::hex(&winner)))
    }
}

/// Deleted tags are omitted from this map. An explicit alias to a missing
/// target stays unresolved, so recreating a name cannot revive old references.
pub struct Catalog {
    pub tags: BTreeMap<DocumentId, Tag>,
    names: BTreeMap<String, DocumentId>,
    aliases: BTreeMap<DocumentId, DocumentId>,
    parents: BTreeMap<DocumentId, DocumentId>,
}
/// Resolves a requested name once, including all IDs merged under a catalogue alias.
pub struct Filter {
    names: BTreeSet<String>,
    ids: std::collections::BTreeSet<DocumentId>,
}
impl Filter {
    pub fn new(name: &str, catalog: Option<&Catalog>) -> Self {
        let name = name_key(name).unwrap_or_else(|_| name.to_owned());
        let mut names = BTreeSet::from([name.clone()]);
        let mut ids = std::collections::BTreeSet::new();
        if let Some(cat) = catalog
            && let Some(id) = cat.named(&name)
        {
            names.extend(
                cat.names
                    .iter()
                    .filter(|(_, target)| **target == id)
                    .map(|(name, _)| name.clone()),
            );
            ids.extend(
                cat.tags
                    .keys()
                    .copied()
                    .filter(|k| cat.resolve(*k) == Some(id)),
            );
        }
        Self { names, ids }
    }
    pub fn matches(&self, entry: &Entry) -> Result<bool, Error> {
        let mut winner = entry
            .tag_references()?
            .into_iter()
            .filter(|(id, _)| self.ids.contains(id))
            .map(|(_, op)| op)
            .max();
        let registers = entry.doc.get_map("registers");
        for key in registers.keys() {
            let (field, rank) = super::split_register(&key)?;
            let Some(name) = field.strip_prefix("tag/") else {
                continue;
            };
            if self.names.contains(name) || name_key(name).is_ok_and(|n| self.names.contains(&n)) {
                let op = (rank.to_owned(), super::scalar(&registers, &key)? == "true");
                winner = winner.max(Some(op));
            }
        }
        Ok(winner.is_some_and(|(_, present)| present))
    }
}

impl Catalog {
    pub fn new(tags: BTreeMap<DocumentId, Tag>) -> Result<Self, Error> {
        let mut names = BTreeMap::new();
        let mut aliases = BTreeMap::new();
        for (&id, tag) in &tags {
            if let Some(target) = tag.alias_of {
                if target >= id {
                    return Err(Error::InvalidSchema);
                }
                aliases.insert(id, target);
            } else {
                let first = *names.entry(name_key(&tag.name)?).or_insert(id);
                if first != id {
                    aliases.insert(id, first);
                }
            }
        }
        // Every alias points downhill. Resolve transitive links in one ordered pass.
        for &id in tags.keys() {
            if let Some(&next) = aliases.get(&id)
                && let Some(&root) = aliases.get(&next)
            {
                aliases.insert(id, root);
            }
        }
        let mut catalog = Self {
            tags,
            names,
            aliases,
            parents: BTreeMap::new(),
        };
        for (&id, tag) in &catalog.tags {
            if !catalog.aliases.contains_key(&id)
                && let Some(parent) = tag.parent.and_then(|p| catalog.resolve(p))
            {
                catalog.parents.insert(id, parent);
            }
        }
        // Break exactly one edge per parent cycle, only in the displayed tree.
        let mut done = BTreeSet::new();
        for &id in catalog.tags.keys() {
            let mut cursor = id;
            let mut path = Vec::new();
            let mut seen = BTreeMap::new();
            while !done.contains(&cursor) {
                if let Some(start) = seen.insert(cursor, path.len()) {
                    if let Some(smallest) = path[start..].iter().min() {
                        catalog.parents.remove(smallest);
                    }
                    break;
                }
                path.push(cursor);
                let Some(&parent) = catalog.parents.get(&cursor) else {
                    break;
                };
                cursor = parent;
            }
            done.extend(path);
        }
        for (&id, tag) in &catalog.tags {
            if let Some(resolved) = catalog.resolve(id) {
                catalog
                    .names
                    .entry(name_key(&tag.name)?)
                    .or_insert(resolved);
            }
        }
        Ok(catalog)
    }
    pub fn named(&self, normalized: &str) -> Option<DocumentId> {
        self.names.get(normalized).copied()
    }
    pub fn resolve(&self, id: DocumentId) -> Option<DocumentId> {
        let id = self.aliases.get(&id).copied().unwrap_or(id);
        self.tags.contains_key(&id).then_some(id)
    }
    pub fn alias_of(&self, id: DocumentId) -> Option<DocumentId> {
        self.aliases.get(&id).copied()
    }
    pub fn parent(&self, id: DocumentId) -> Option<DocumentId> {
        self.parents.get(&id).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tag(name: &str, parent: Option<u8>, alias: Option<u8>) -> Tag {
        Tag {
            name: name.into(),
            parent: parent.map(|i| [i; 16]),
            alias_of: alias.map(|i| [i; 16]),
        }
    }
    #[test]
    fn aliases_are_case_sensitive_and_a_missing_target_is_not_recreated_by_name() {
        let tags = BTreeMap::from([
            ([2; 16], tag("Trip", None, None)),
            ([3; 16], tag(" Trip ", None, None)),
            ([4; 16], tag("trip", None, None)),
            ([5; 16], tag("Trip", None, Some(1))),
            ([6; 16], tag("former", None, Some(3))),
        ]);
        let view = Catalog::new(tags).unwrap();
        assert_eq!(view.resolve([2; 16]), Some([2; 16]));
        assert_eq!(view.alias_of([3; 16]), Some([2; 16]));
        assert_eq!(view.resolve([4; 16]), Some([4; 16]));
        assert_eq!(view.resolve([5; 16]), None);
        assert_eq!(view.resolve([6; 16]), Some([2; 16]));
        assert_eq!(name_key("  Day\t  trip ").unwrap(), "Day trip");
    }
    #[test]
    fn parent_cycle_displays_a_tree_without_editing_the_records() {
        let tags = BTreeMap::from([
            ([1; 16], tag("one", Some(3), None)),
            ([2; 16], tag("two", Some(1), None)),
            ([3; 16], tag("three", Some(2), None)),
            ([4; 16], tag("four", Some(3), None)),
        ]);
        let view = Catalog::new(tags).unwrap();
        assert_eq!(view.parent([1; 16]), None);
        assert_eq!(view.tags[&[1; 16]].parent, Some([3; 16]));
        assert_eq!(view.parent([2; 16]), Some([1; 16]));
        assert_eq!(view.parent([4; 16]), Some([3; 16]));
    }
}
