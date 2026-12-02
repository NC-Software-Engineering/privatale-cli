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
//! A contact field keeps all concurrent versions until their author explicitly chooses.
use super::Entry;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Debug, Clone, Copy, Ord, PartialOrd, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    Name,
    Email,
    Phone,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    field: Field,
    value: String,
    replaces: BTreeSet<String>,
}

pub type Choices = BTreeMap<String, String>;
pub type Fields = BTreeMap<Field, Choices>;

pub(crate) fn validate(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err("E_USAGE");
    }
    Ok(())
}

pub fn append(
    entry: &mut Entry,
    key: &str,
    field: Field,
    value: &str,
    replaces: BTreeSet<String>,
) -> Result<()> {
    crate::references::parse_id(key).map_err(|_| "E_ID")?;
    validate(value)?;
    let encoded = serde_json::to_string(&Edit {
        field,
        value: value.into(),
        replaces,
    })
    .map_err(|_| "E_DOCUMENT")?;
    entry
        .append_module_values(&[(key, &encoded)])
        .map_err(|_| "E_DOCUMENT")
}

// Each immutable edit names only the versions of its own field observed by the writer.
// The union of edits projects to the same live choices regardless of delivery order.
pub fn fields(entry: &Entry) -> Result<Fields> {
    let mut edits = BTreeMap::new();
    for (id, encoded) in entry.module_values().map_err(|_| "E_DOCUMENT")? {
        crate::references::parse_id(&id).map_err(|_| "E_ID")?;
        let edit: Edit = serde_json::from_str(&encoded).map_err(|_| "E_DOCUMENT")?;
        validate(&edit.value).map_err(|_| "E_DOCUMENT")?;
        edits.insert(id, edit);
    }
    let mut retired = BTreeSet::new();
    for (id, edit) in &edits {
        for base in &edit.replaces {
            if base == id || edits.get(base).map(|e| e.field) != Some(edit.field) {
                return Err("E_DOCUMENT");
            }
            retired.insert(base);
        }
    }
    let mut fields = Fields::new();
    for (id, edit) in &edits {
        if !retired.contains(id) {
            fields
                .entry(edit.field)
                .or_default()
                .insert(id.clone(), edit.value.clone());
        }
    }
    if !fields.contains_key(&Field::Name) {
        return Err("E_DOCUMENT");
    }
    Ok(fields)
}

pub fn view(
    id: &str,
    entry: &Entry,
    mut status: impl FnMut(&str) -> Result<&'static str>,
) -> Result<Value> {
    entry.plaintext_export().map_err(|_| "E_ENCRYPTED_ONLY")?;
    if entry.is_deleted().map_err(|_| "E_DOCUMENT")? {
        return Ok(json!({"id":id,"deleted":true,"needsReview":false}));
    }
    let fields = fields(entry)?;
    let mut links = BTreeMap::new();
    for target in entry.contact_links().map_err(|_| "E_DOCUMENT")? {
        let target = super::hex(&target);
        links.insert(target.clone(), status(&target)?);
    }
    Ok(
        json!({"id":id,"deleted":false,"links":links,"needsReview":fields.values().any(|choices|choices.len()>1),"fields":fields}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::documents::{Budget, Replica};

    #[test]
    fn contact_view_keeps_concurrent_names_and_resolution_retires_both() {
        let replica = Replica {
            device_id: [3; 16],
            peer_id: 1,
        };
        let budget = Budget {
            encoded_bytes: 1 << 20,
            text_bytes: 1024,
        };
        let mut entry = Entry::create([1; 16], 1, replica, budget, 0, "", "").unwrap();
        let id = super::super::hex(&entry.id());
        let left = format!("{:032x}", 2);
        let right = format!("{:032x}", 3);
        let chosen = format!("{:032x}", 4);
        let edit = |value: &str, replaces: &[&str]| {
            serde_json::to_string(&json!({"field":"name","value":value,"replaces":replaces}))
                .unwrap()
        };
        entry
            .append_module_values(&[(&left, &edit("A", &[])), (&right, &edit("B", &[]))])
            .unwrap();
        let project = |e: &Entry| view(&id, e, |_| panic!("no linked contacts")).unwrap();
        let competing = project(&entry);
        assert_eq!(competing["needsReview"], true);
        assert_eq!(
            competing["fields"]["name"],
            json!({left.clone(): "A", right.clone(): "B"})
        );
        entry
            .append_module_values(&[(&chosen, &edit("A", &[&left, &right]))])
            .unwrap();
        let resolved = project(&entry);
        assert_eq!(resolved["needsReview"], false);
        assert_eq!(resolved["fields"]["name"], json!({chosen: "A"}));
    }
}
