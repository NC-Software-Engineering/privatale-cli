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
//! Canonical journal interchange. All IDs are complete, independent of CLI display settings.
pub mod modules;
pub mod writer;
use crate::{
    documents::{self, DocumentId, Entry, front_matter, tags::Catalog},
    references::{Document, TargetState},
    stream_v1::{JOURNAL, TAGS},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnresolvedTag,
    Version,
    Field,
    Id,
    Value,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
impl Error {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnresolvedTag => "unresolved_tag",
            Self::Version => "version",
            Self::Field => "field",
            Self::Id => "id",
            Self::Value => "value",
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Tag {
    #[serde(rename = "ref")]
    pub reference: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub name: Option<String>,
    pub aliases: Vec<String>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Link {
    #[serde(rename = "ref")]
    pub reference: String,
    pub state: String,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Attachment {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Record {
    pub schema_version: u32,
    pub kind: String,
    pub id: String,
    pub created_by: String,
    pub created_at: u64,
    pub revision: u64,
    pub markdown: String,
    pub deleted: bool,
    pub needs_review: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub copy_of_revision: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub tags: Vec<Tag>,
    pub internal_links: Vec<Link>,
    pub attachments: Vec<Attachment>,
    pub meta: BTreeMap<String, Metadata>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub schema_version: u32,
    pub kind: String,
    pub records: Vec<String>,
    pub files: Vec<String>,
    pub omitted_encrypted_only: u64,
    pub omitted_sensitive: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub modules: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_modules: Vec<String>,
}
impl Default for Manifest {
    fn default() -> Self {
        Self {
            schema_version: 1,
            kind: "manifest".into(),
            records: Vec::new(),
            files: Vec::new(),
            omitted_encrypted_only: 0,
            omitted_sensitive: 0,
            modules: BTreeMap::new(),
            disabled_modules: Vec::new(),
        }
    }
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Bundle {
    pub schema_version: u32,
    pub kind: String,
    pub entries: Vec<Record>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[serde(rename = "entriesByModule")]
    pub groups: BTreeMap<String, Vec<modules::ModuleRecord>>,
    pub files: BTreeMap<String, String>,
    pub manifest: Manifest,
}

fn id(value: &str) -> Result<DocumentId, Error> {
    format!("{JOURNAL}/{value}")
        .parse::<Document>()
        .map(|d| d.id())
        .map_err(|_| Error::Id)
}
fn full(id: DocumentId) -> String {
    format!("{:032x}", u128::from_be_bytes(id))
}
fn addr(module: &str, id: DocumentId) -> Result<String, Error> {
    Document::new(module, id)
        .map(|d| d.to_string())
        .map_err(|_| Error::Id)
}
fn address(text: &str, module: Option<&str>) -> Result<(), Error> {
    let doc: Document = text.parse().map_err(|_| Error::Id)?;
    if module.is_some_and(|s| s != doc.module()) {
        return Err(Error::Id);
    }
    Ok(())
}
fn header(version: u32, kind: &str, expected: &str) -> Result<(), Error> {
    if version != 1 {
        return Err(Error::Version);
    }
    if kind != expected {
        return Err(Error::Value);
    }
    Ok(())
}
fn sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|p| p[0] < p[1])
}
fn val<T>(r: Result<T, documents::Error>) -> Result<T, Error> {
    r.map_err(|_| Error::Value)
}

fn entry_tags(entry: &Entry, catalog: Option<&Catalog>) -> Result<Vec<Tag>, Error> {
    let mut tag_ops = BTreeMap::new();
    for (id, op) in val(entry.tag_references())? {
        let canonical = catalog.and_then(|c| c.resolve(id)).unwrap_or(id);
        let best = tag_ops.entry(canonical).or_insert(op.clone());
        if op > *best {
            *best = op;
        }
    }
    for (name, active) in val(entry.tags())? {
        let Some((catalog, id)) = catalog.and_then(|cat| {
            cat.named(&documents::tags::name_key(&name).ok()?)
                .map(|id| (cat, id))
        }) else {
            if active {
                return Err(Error::UnresolvedTag);
            }
            continue;
        };
        let present = val(documents::tags::Filter::new(&name, Some(catalog)).matches(entry))?;
        tag_ops.insert(id, (String::new(), present));
    }
    let mut tags = Vec::new();
    for (id, (_, present)) in tag_ops {
        if present {
            let name = catalog
                .and_then(|c| c.tags.get(&id))
                .map(|t| t.name.clone());
            let aliases = catalog
                .into_iter()
                .flat_map(|c| {
                    c.tags
                        .iter()
                        .filter(move |(k, _)| **k != id && c.resolve(**k) == Some(id))
                        .map(|(_, t)| t.name.clone())
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            tags.push(Tag {
                reference: addr(TAGS, id)?,
                name,
                aliases,
            });
        }
    }
    Ok(tags)
}
fn validate_tags(tags: &[Tag]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for t in tags {
        address(&t.reference, Some(TAGS))?;
        if !seen.insert(&t.reference) || !sorted(&t.aliases) {
            return Err(Error::Value);
        }
    }
    Ok(())
}
fn entry_attachments(entry: &Entry) -> Result<Vec<Attachment>, Error> {
    Ok(val(entry.attachments())?
        .into_values()
        .filter(|a| !a.deleted)
        .map(|a| Attachment {
            id: full(a.id),
            file_name: a.file_name,
        })
        .collect())
}
fn validate_attachments(attachments: &[Attachment]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for a in attachments {
        id(&a.id)?;
        if !seen.insert(&a.id)
            || a.file_name
                .as_deref()
                .is_some_and(|s| documents::attachment_file_name(s).as_deref() != Some(s))
        {
            return Err(Error::Value);
        }
    }
    Ok(())
}
impl Record {
    pub fn from_entry(
        entry: &Entry,
        revision: u64,
        catalog: Option<&Catalog>,
        mut state: impl FnMut(Document) -> Result<TargetState, Error>,
    ) -> Result<Self, Error> {
        val(entry.plaintext_export())?;
        let source = val(entry.import_origin())?;
        let copy = val(entry.copy_origin())?;
        let date = val(entry.entry_date())?;
        let tags = entry_tags(entry, catalog)?;
        let markdown = entry.markdown();
        let internal_links = documents::links::targets(&markdown)
            .into_iter()
            .map(|d| {
                Ok(Link {
                    reference: d.to_string(),
                    state: state(d)?.as_str().into(),
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            schema_version: 1,
            kind: "journal".into(),
            id: full(entry.id()),
            created_by: entry.created_by().into(),
            created_at: entry.created_at().parse().map_err(|_| Error::Value)?,
            revision,
            markdown,
            deleted: val(entry.is_deleted())?,
            needs_review: val(entry.review())?.is_some(),
            entry_date: (!date.is_empty()).then_some(date),
            parent: val(entry.journal_parent())?
                .map(|id| addr(JOURNAL, id))
                .transpose()?,
            copy_of: copy.map(|(id, _)| addr(JOURNAL, id)).transpose()?,
            copy_of_revision: copy.map(|(_, rev)| rev),
            imported_from: source.as_ref().map(|o| o.imported_from.clone()),
            source_instance: source.as_ref().map(|o| o.source_instance.clone()),
            source_id: source.map(|o| o.source_id),
            tags,
            internal_links,
            attachments: entry_attachments(entry)?,
            meta: val(entry.metadata_fields())?
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        Metadata {
                            kind: v.kind,
                            value: v.value,
                        },
                    )
                })
                .collect(),
        })
    }
    pub fn validate(&self) -> Result<(), Error> {
        header(self.schema_version, &self.kind, "journal")?;
        id(&self.id)?;
        id(&self.created_by)?;
        if self.revision == 0
            || self.copy_of.is_some() != self.copy_of_revision.is_some()
            || self.copy_of.as_deref() == Some(&format!("{JOURNAL}/{}", self.id))
            || self.copy_of_revision == Some(0)
        {
            return Err(Error::Value);
        }
        for s in [&self.copy_of, &self.parent].into_iter().flatten() {
            address(s, Some(JOURNAL))?;
        }
        if let Some(date) = &self.entry_date
            && !documents::dates::interval(date).is_ok_and(|v| v.is_some())
        {
            return Err(Error::Value);
        }
        let origin = [&self.imported_from, &self.source_instance, &self.source_id];
        if origin.iter().any(|o| o.is_some())
            && origin.iter().any(|v| {
                v.as_ref()
                    .is_none_or(|s| s.is_empty() || s.chars().any(char::is_control))
            })
        {
            return Err(Error::Value);
        }
        validate_tags(&self.tags)?;
        let mut seen = BTreeSet::new();
        for l in &self.internal_links {
            address(&l.reference, None)?;
            if !seen.insert(&l.reference)
                || !matches!(
                    l.state.as_str(),
                    "active" | "trashed" | "purged" | "unknown"
                )
            {
                return Err(Error::Value);
            }
        }
        seen.clear();
        if !documents::links::targets(&self.markdown)
            .into_iter()
            .map(|d| d.to_string())
            .eq(self.internal_links.iter().map(|l| l.reference.clone()))
        {
            return Err(Error::Value);
        }
        validate_attachments(&self.attachments)?;
        for v in self.meta.values() {
            front_matter::Value::new(&v.kind, &v.value).map_err(|_| Error::Value)?;
        }
        Ok(())
    }
}
impl Manifest {
    pub fn validate(&self) -> Result<(), Error> {
        header(self.schema_version, &self.kind, "manifest")?;
        if !sorted(&self.records) || !sorted(&self.files) {
            return Err(Error::Value);
        }
        if !sorted(&self.disabled_modules) {
            return Err(Error::Value);
        }
        if self
            .disabled_modules
            .iter()
            .any(|label| label != JOURNAL && !modules::LABELS.contains(&label.as_str()))
            || (!self.records.is_empty() && self.disabled_modules.iter().any(|m| m == JOURNAL))
        {
            return Err(Error::Value);
        }
        for (label, ids) in &self.modules {
            if !modules::LABELS.contains(&label.as_str()) {
                return Err(Error::Value);
            }
            if self.disabled_modules.contains(label) || !sorted(ids) {
                return Err(Error::Value);
            }
            for item in ids {
                id(item)?;
            }
        }
        for s in &self.records {
            id(s)?;
        }
        for s in &self.files {
            let (records, name) = match s.split_once('/') {
                None => (&self.records, s.as_str()),
                Some(("finance", name)) => (self.modules.get("finance").ok_or(Error::Value)?, name),
                _ => return Err(Error::Id),
            };
            let (doc, attachment) = name
                .strip_suffix(".bin")
                .and_then(|v| v.split_once('-'))
                .ok_or(Error::Id)?;
            id(doc)?;
            id(attachment)?;
            if records.binary_search_by(|s| s.as_str().cmp(doc)).is_err() {
                return Err(Error::Value);
            }
        }
        Ok(())
    }
}

pub enum Export {
    Module(Box<modules::ModuleRecord>),
    Record(Box<Record>),
    Manifest(Manifest),
    Bundle(Bundle),
}
fn check_version(v: &serde_json::Value) -> Result<(), Error> {
    if v.get("schemaVersion").is_none() || v.get("kind").is_none() {
        return Err(Error::Field);
    }
    if v.get("schemaVersion").and_then(|v| v.as_u64()) != Some(1) {
        return Err(Error::Version);
    }
    Ok(())
}
fn check_id_types(v: &serde_json::Value) -> Result<(), Error> {
    let check = |value: &serde_json::Value| {
        if value.is_string() {
            Ok(())
        } else {
            Err(Error::Id)
        }
    };
    let kind = v["kind"].as_str();
    if matches!(kind, Some("tags" | "finance" | "contacts"))
        && let Some(value) = v.get("id")
    {
        check(value)?;
    }
    if v["kind"] == "tags" {
        for field in ["aliasOf", "parent"] {
            if let Some(value) = v.get(field) {
                check(value)?;
            }
        }
    }
    if v["kind"] == "finance" {
        if let Some(heads) = v["heads"].as_array() {
            for head in heads {
                check(head)?;
            }
        }
        if let Some(value) = v.get("agreedVersion") {
            check(value)?;
        }
        for field in ["debit", "credit"] {
            if let Some(value) = v["header"].get(field)
                && !value.is_null()
            {
                check(value)?;
            }
        }
        if let Some(versions) = v["versions"].as_object() {
            for version in versions.values() {
                if let Some(parents) = version["parents"].as_array() {
                    for parent in parents {
                        check(parent)?;
                    }
                }
            }
        }
    }
    match v.get("kind").and_then(|k| k.as_str()) {
        Some("journal" | "finance") => {
            if kind == Some("journal") {
                for field in ["id", "createdBy", "parent", "copyOf"] {
                    if let Some(value) = v.get(field) {
                        check(value)?;
                    }
                }
            }
            for (list, field) in [
                ("tags", "ref"),
                ("internalLinks", "ref"),
                ("attachments", "id"),
            ] {
                if let Some(rows) = v[list].as_array() {
                    for value in rows.iter().filter_map(|row| row.get(field)) {
                        check(value)?;
                    }
                }
            }
        }
        Some("manifest") => {
            if let Some(modules) = v["modules"].as_object() {
                for ids in modules.values().filter_map(|v| v.as_array()) {
                    for id in ids {
                        check(id)?;
                    }
                }
            }
            for field in ["records", "files"] {
                if let Some(items) = v[field].as_array() {
                    for item in items {
                        check(item)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}
impl Export {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let v = unique_json(bytes)?;
        check_version(&v)?;
        check_id_types(&v)?;
        match v.get("kind").and_then(|v| v.as_str()) {
            Some("contacts" | "finance" | "tags") => {
                let record: modules::ModuleRecord = read(v)?;
                record.validate()?;
                Ok(Self::Module(Box::new(record)))
            }
            Some("journal") => {
                let r: Record = read(v)?;
                r.validate()?;
                Ok(Self::Record(Box::new(r)))
            }
            Some("manifest") => {
                let m: Manifest = read(v)?;
                m.validate()?;
                Ok(Self::Manifest(m))
            }
            Some("bundle") => {
                let manifest = v.get("manifest").ok_or(Error::Field)?;
                check_version(manifest)?;
                check_id_types(manifest)?;
                if let Some(entries) = v.get("entries").and_then(|v| v.as_array()) {
                    for entry in entries {
                        check_version(entry)?;
                        check_id_types(entry)?;
                    }
                }
                if let Some(groups) = v["entriesByModule"].as_object() {
                    for rows in groups.values().filter_map(|g| g.as_array()) {
                        for row in rows {
                            check_version(row)?;
                            check_id_types(row)?;
                        }
                    }
                }
                let b: Bundle = read(v)?;
                b.manifest.validate()?;
                if !b.entries.iter().map(|r| &r.id).eq(&b.manifest.records)
                    || !b.files.keys().eq(&b.manifest.files)
                {
                    return Err(Error::Value);
                }
                if !b.groups.keys().eq(b.manifest.modules.keys())
                    || b.groups
                        .values()
                        .flatten()
                        .map(modules::ModuleRecord::omitted_sensitive)
                        .sum::<u64>()
                        != b.manifest.omitted_sensitive
                {
                    return Err(Error::Value);
                }
                for (module, rows) in &b.groups {
                    if !rows
                        .iter()
                        .map(|r| r.id())
                        .eq(b.manifest.modules[module].iter().map(String::as_str))
                    {
                        return Err(Error::Value);
                    }
                    for row in rows {
                        if row.label() != module {
                            return Err(Error::Value);
                        }
                        row.validate()?;
                    }
                }
                for r in &b.entries {
                    r.validate()?;
                }
                for (file, data) in &b.files {
                    if data.len() % 2 != 0
                        || !data
                            .bytes()
                            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
                    {
                        return Err(Error::Value);
                    }
                    let (label, name) = file.split_once('/').unwrap_or((JOURNAL, file));
                    let (doc, aid) = name
                        .trim_end_matches(".bin")
                        .split_once('-')
                        .ok_or(Error::Id)?;
                    let attachments = if label == JOURNAL {
                        let index = b
                            .entries
                            .binary_search_by(|r| r.id.as_str().cmp(doc))
                            .map_err(|_| Error::Value)?;
                        &b.entries[index].attachments[..]
                    } else {
                        let rows = b.groups.get(label).ok_or(Error::Value)?;
                        let index = rows
                            .binary_search_by(|r| r.id().cmp(doc))
                            .map_err(|_| Error::Value)?;
                        rows[index].attachments()
                    };
                    if !attachments.iter().any(|a| a.id == aid) {
                        return Err(Error::Value);
                    }
                }
                Ok(Self::Bundle(b))
            }
            _ => Err(Error::Value),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Module(record) => canonical(record),
            Self::Record(r) => canonical(r),
            Self::Manifest(m) => canonical(m),
            Self::Bundle(b) => canonical(b),
        }
    }
}
fn read<T: serde::de::DeserializeOwned + Serialize>(v: serde_json::Value) -> Result<T, Error> {
    let t: T = serde_json::from_value(v.clone()).map_err(|e| {
        if e.to_string().starts_with("unknown field") || e.to_string().starts_with("missing field")
        {
            Error::Field
        } else {
            Error::Value
        }
    })?;
    // Option fields have one encoding: omission. Required nullable fields must be present.
    let normalized = serde_json::to_value(&t).map_err(|_| Error::Value)?;
    if normalized != v {
        return Err(Error::Value);
    }
    Ok(t)
}

pub fn canonical(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    let mut v = serde_json::to_value(value).map_err(|_| Error::Value)?;
    v.sort_all_objects();
    let mut bytes = serde_json::to_vec(&v).map_err(|_| Error::Value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn unique_json(bytes: &[u8]) -> Result<serde_json::Value, Error> {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use serde_json::Value;
    struct Unique(Value);
    impl<'de> Deserialize<'de> for Unique {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> Visitor<'de> for V {
                type Value = Unique;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("a JSON value with unique keys")
                }
                fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                    Ok(Unique(Value::Null))
                }
                fn visit_bool<E: de::Error>(self, v: bool) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_i64<E: de::Error>(self, v: i64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_f64<E: de::Error>(self, v: f64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<Unique, E> {
                    Ok(Unique(v.into()))
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                    let mut arr = Vec::new();
                    while let Some(Unique(v)) = a.next_element()? {
                        arr.push(v)
                    }
                    Ok(Unique(Value::Array(arr)))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                    let mut map = serde_json::Map::new();
                    while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                        if map.insert(k, v).is_some() {
                            return Err(de::Error::custom("duplicate key"));
                        }
                    }
                    Ok(Unique(Value::Object(map)))
                }
            }
            d.deserialize_any(V)
        }
    }
    serde_json::from_slice::<Unique>(bytes)
        .map(|u| u.0)
        .map_err(|e| {
            if e.to_string().starts_with("duplicate key") {
                Error::Field
            } else {
                Error::Value
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_membership_and_id_operations_share_one_exported_tag() {
        use documents::{Budget, Replica, tags::Tag as CatalogTag};
        let id = [2; 16];
        let catalog = Catalog::new(BTreeMap::from([(
            id,
            CatalogTag {
                name: "work".into(),
                parent: None,
                alias_of: None,
            },
        )]))
        .unwrap();
        let mut e = Entry::create(
            [1; 16],
            1,
            Replica {
                device_id: [3; 16],
                peer_id: 3,
            },
            Budget {
                encoded_bytes: 1_000_000,
                text_bytes: 100_000,
            },
            1,
            "",
            "",
        )
        .unwrap();
        let record = |e: &Entry, catalog: Option<&Catalog>| {
            Record::from_entry(e, 1, catalog, |_| Ok(TargetState::Unknown))
        };
        e.set_tag("work", true).unwrap();
        assert_eq!(record(&e, None).unwrap_err(), Error::UnresolvedTag);
        assert_eq!(
            record(&e, Some(&catalog)).unwrap().tags[0].reference,
            addr(TAGS, id).unwrap()
        );
        e.set_tag_id(id, false).unwrap();
        assert!(record(&e, Some(&catalog)).unwrap().tags.is_empty());
        e.set_tag("work", true).unwrap();
        assert_eq!(record(&e, Some(&catalog)).unwrap().tags.len(), 1);
    }
    #[test]
    fn decoder_reports_unknown_members_and_versions_before_numeric_conversion() {
        let mut v: serde_json::Value = serde_json::from_slice(include_bytes!(
            "../../../test-vectors/export-json-v1/valid-bundle.json"
        ))
        .unwrap();
        let err = |v: &serde_json::Value| {
            Export::decode(&serde_json::to_vec(v).unwrap())
                .err()
                .unwrap()
        };
        for n in [serde_json::json!(-1), serde_json::json!(1.5)] {
            v["unexpected"] = n;
            assert_eq!(err(&v), Error::Field);
        }
        v.as_object_mut().unwrap().remove("unexpected");
        v["manifest"]["schemaVersion"] = serde_json::json!(1u64 << 32);
        assert_eq!(err(&v), Error::Version);
        v["manifest"]["schemaVersion"] = 1.into();
        v["entries"][0]["schemaVersion"] = (-1).into();
        assert_eq!(err(&v), Error::Version);
        v["entries"][0]["schemaVersion"] = 1.into();
        v["entries"][1]["tags"][0]
            .as_object_mut()
            .unwrap()
            .remove("name");
        assert_eq!(err(&v), Error::Field);
    }
    #[test]
    fn decoder_conforms_to_independent_export_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-vectors/export-json-v1");
        for f in std::fs::read_dir(path).unwrap() {
            let f = f.unwrap();
            let name = f.file_name().into_string().unwrap();
            let bytes = std::fs::read(f.path()).unwrap();
            match Export::decode(&bytes) {
                Ok(doc) => {
                    assert!(name.starts_with("valid-"), "{name}");
                    assert_eq!(doc.encode().unwrap(), bytes, "{name}");
                }
                Err(e) => assert_eq!(
                    Some(e.code()),
                    name.strip_prefix("invalid-")
                        .and_then(|s| s.split('-').next()),
                    "{name}"
                ),
            }
        }
        assert_eq!(unique_json(br#"{"a":{"b":1,"b":2}}"#), Err(Error::Field));
    }
}
