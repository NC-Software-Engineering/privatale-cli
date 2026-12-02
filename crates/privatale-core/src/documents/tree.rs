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
//! Journal hierarchy projection. Concurrent edits can form a cycle in storage.
use super::{DocumentId, Entry, Error};
use crate::references::{self, TargetState};
use std::collections::{BTreeMap, BTreeSet};

impl Entry {
    pub fn journal_parent(&self) -> Result<Option<DocumentId>, Error> {
        let raw = self
            .optional_register(references::PARENT)?
            .unwrap_or_default();
        references::parse_parent(&raw).map_err(|_| Error::InvalidSchema)
    }

    pub fn set_journal_parent(&mut self, parent: Option<DocumentId>) -> Result<(), Error> {
        let value = references::parent_value(parent).map_err(|_| Error::InvalidSchema)?;
        self.edit(|e, clock| e.write_register(references::PARENT, clock, &value))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub parent: Option<DocumentId>,
    pub deleted: bool,
}
pub struct Row {
    pub id: DocumentId,
    pub parent: Option<DocumentId>,
    pub parent_state: Option<TargetState>,
    pub depth: usize,
}

/// Supply the page and its available ancestors. Return just page members,
/// visiting ancestors first. A missing or trashed parent breaks the display edge.
pub fn page(nodes: &BTreeMap<DocumentId, Node>, visible: &BTreeSet<DocumentId>) -> Vec<Row> {
    let mut parents: BTreeMap<_, _> = nodes
        .iter()
        .filter_map(|(&id, n)| {
            n.parent
                .filter(|p| nodes.get(p).is_some_and(|p| !p.deleted))
                .map(|p| (id, p))
        })
        .collect();
    let mut done = BTreeSet::new();
    for &id in nodes.keys() {
        let mut path = Vec::new();
        let mut seen = BTreeMap::new();
        let mut current = id;
        while !done.contains(&current) {
            if let Some(start) = seen.insert(current, path.len()) {
                parents.remove(path[start..].iter().min().expect("nonempty cycle"));
                break;
            }
            path.push(current);
            let Some(&next) = parents.get(&current) else {
                break;
            };
            current = next;
        }
        done.extend(path);
    }
    let mut children = BTreeMap::<_, Vec<_>>::new();
    for &id in nodes.keys() {
        children
            .entry(parents.get(&id).copied())
            .or_default()
            .push(id);
    }
    let mut stack: Vec<_> = children
        .remove(&None)
        .unwrap_or_default()
        .into_iter()
        .rev()
        .map(|id| (id, 0usize))
        .collect();
    let mut out = Vec::new();
    while let Some((id, depth)) = stack.pop() {
        if visible.contains(&id) {
            let parent_state = nodes[&id]
                .parent
                .map(|p| TargetState::from_local(nodes.get(&p).map(|n| n.deleted), false));
            out.push(Row {
                id,
                parent: parents.get(&id).copied(),
                parent_state,
                depth,
            });
        }
        if let Some(list) = children.remove(&Some(id)) {
            stack.extend(list.into_iter().rev().map(|id| (id, (depth + 1).min(63))));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn page_resolves_unlisted_ancestors_and_caps_depth() {
        let mut nodes = BTreeMap::new();
        for n in 1..=80u8 {
            nodes.insert(
                [n; 16],
                Node {
                    parent: (n > 1).then_some([n - 1; 16]),
                    deleted: false,
                },
            );
        }
        let visible = BTreeSet::from([[2; 16], [80; 16]]);
        let rows = page(&nodes, &visible);
        assert_eq!(
            rows.iter().map(|r| (r.id[0], r.depth)).collect::<Vec<_>>(),
            [(2, 1), (80, 63)]
        );
        nodes.get_mut(&[1; 16]).unwrap().parent = Some([80; 16]);
        assert_eq!(page(&nodes, &BTreeSet::from([[1; 16]]))[0].parent, None);
    }
}
