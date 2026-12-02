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
//! Front-matter mapping on a syntax tree. File parsers supply scalar style.
use super::{DocumentId, Entry, dates, tags};
use crate::{references::Document, stream_v1::JOURNAL};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Node {
    Plain(String),
    Quoted(String),
    /// An explicitly date-typed scalar (needed for a year that also parses as a number).
    Date(String),
    Sequence(Vec<Node>),
    Mapping(Vec<(String, Node)>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Value {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Eq, PartialEq)]
pub enum MapError {
    InvalidKey,
    DuplicateKey,
    InvalidValue,
    Limit,
    UnknownType,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub id: Option<DocumentId>,
    pub date: Option<String>,
    pub tags: Vec<String>,
    pub parent: Option<DocumentId>,
    pub meta: BTreeMap<String, Value>,
}

const MAX_DEPTH: usize = 32;
const MAX_VALUE: usize = 1 << 20;
const MAX_KEYS: usize = 1024;

fn key_ok(key: &str) -> bool {
    !key.is_empty() && key.len() <= 64 && !key.contains('/') && !key.chars().any(char::is_control)
}
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn number(s: &str) -> bool {
    let n = s.strip_prefix('-').unwrap_or(s);
    let (whole, fraction) = n.split_once('.').map_or((n, None), |(a, b)| (a, Some(b)));
    digits(whole)
        && (whole == "0" || !whole.starts_with('0'))
        && s != "-0"
        && fraction.is_none_or(|f| digits(f) && !f.ends_with('0'))
}

// Recognize noncanonical numeric tokens lexically, without rounding or converting to f64.
fn numeric_token(s: &str) -> bool {
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    if let Some(hex) = unsigned.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if let Some(octal) = unsigned.strip_prefix("0o") {
        return !octal.is_empty() && octal.bytes().all(|b| matches!(b, b'0'..=b'7'));
    }
    if unsigned.eq_ignore_ascii_case(".inf") || unsigned.eq_ignore_ascii_case(".nan") {
        return true;
    }
    let (mantissa, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or((unsigned, None), |(a, b)| (a, Some(b)));
    let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    (!whole.is_empty() || !frac.is_empty())
        && whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
        && exponent.is_none_or(|e| digits(e.strip_prefix(['+', '-']).unwrap_or(e)))
}

fn plain_kind(s: &str) -> &'static str {
    if matches!(s, "true" | "false") {
        "bool"
    } else if number(s) {
        "number"
    } else if dates::interval(s).is_ok_and(|v| v.is_some()) {
        "date"
    } else if Document::parse_markdown(s).is_ok_and(|r| r.is_some()) {
        "ref"
    } else if matches!(s, "null" | "Null" | "NULL" | "~") || numeric_token(s) {
        "yaml"
    } else {
        "string"
    }
}

impl Value {
    pub fn new(kind: &str, value: &str) -> Result<Self, MapError> {
        let v = Self {
            kind: kind.into(),
            value: value.into(),
        };
        v.validate()?;
        Ok(v)
    }
    fn validate(&self) -> Result<(), MapError> {
        if self.value.len() > MAX_VALUE {
            return Err(MapError::Limit);
        }
        if self.kind.is_empty()
            || self.kind.contains(':')
            || self.kind.chars().any(char::is_control)
        {
            return Err(MapError::InvalidValue);
        }
        let s = &self.value;
        let ok = match self.kind.as_str() {
            "bool" => matches!(s.as_str(), "true" | "false"),
            "number" => number(s),
            "date" => dates::interval(s).is_ok_and(|d| d.is_some()),
            "ref" => Document::parse_markdown(s).is_ok_and(|d| d.is_some()),
            "yaml" => {
                let node = flow::parse(s)?;
                return if matches!(&node, Node::Mapping(_) | Node::Sequence(_))
                    || matches!(&node,Node::Plain(p) if plain_kind(p)=="yaml")
                {
                    if flow::write(&node)? == *s {
                        Ok(())
                    } else {
                        Err(MapError::InvalidValue)
                    }
                } else {
                    Err(MapError::InvalidValue)
                };
            }
            _ => true,
        };
        if ok {
            Ok(())
        } else {
            Err(MapError::InvalidValue)
        }
    }
    fn decode(encoded: &str, typed: bool) -> Result<Self, MapError> {
        if typed {
            let (kind, value) = encoded.split_once(':').ok_or(MapError::InvalidValue)?;
            Self::new(kind, value)
        } else {
            Ok(Self {
                kind: "string".into(),
                value: encoded.into(),
            })
        }
    }
    fn node(&self) -> Result<Node, MapError> {
        self.validate()?;
        Ok(match self.kind.as_str() {
            "string" => Node::Quoted(self.value.clone()),
            "date" if number(&self.value) => Node::Date(self.value.clone()),
            "date" | "number" | "bool" | "ref" => Node::Plain(self.value.clone()),
            "yaml" => flow::parse(&self.value)?,
            _ => return Err(MapError::UnknownType),
        })
    }
}

pub(super) fn validate_register(key: &str, value: &str) -> Result<(), super::Error> {
    if !key_ok(key) {
        return Err(super::Error::InvalidSchema);
    }
    Value::decode(value, true)
        .map(|_| ())
        .map_err(|_| super::Error::InvalidSchema)
}

impl Entry {
    pub(super) fn is_typed_metadata(&self, ranked_key: &str) -> bool {
        self.doc
            .get_map("typedMetadataV1")
            .get(ranked_key)
            .is_some()
    }
    pub(super) fn mark_typed_metadata(&self, field: &str, clock: &str) -> Result<(), super::Error> {
        let key = format!("{field}/{clock}/{}", super::hex(&self.replica.device_id));
        self.doc
            .get_map("typedMetadataV1")
            .insert(&key, true)
            .map_err(|_| super::Error::Crdt)
    }

    pub fn set_metadata(&mut self, key: &str, value: &Value) -> Result<(), super::Error> {
        if !key_ok(key) || matches!(key, "id" | "date" | "tags" | "parent") {
            return Err(super::Error::InvalidSchema);
        }
        value.validate().map_err(|_| super::Error::InvalidSchema)?;
        let fields = self.metadata_fields()?;
        if fields.len() >= MAX_KEYS && !fields.contains_key(key) {
            return Err(super::Error::TooLarge);
        }
        self.edit(|e, clock| {
            e.mark_typed_metadata(&format!("meta/{key}"), clock)?;
            e.write_register(
                &format!("meta/{key}"),
                clock,
                &format!("{}:{}", value.kind, value.value),
            )
        })
    }
    pub fn metadata_fields(&self) -> Result<BTreeMap<String, Value>, super::Error> {
        self.extension_values()?
            .into_iter()
            .filter_map(|(k, v)| {
                k.strip_prefix("meta/").map(|name| {
                    Value::decode(&v.text, v.typed)
                        .map(|value| (name.to_owned(), value))
                        .map_err(|_| super::Error::InvalidSchema)
                })
            })
            .collect()
    }
}

fn scalar(n: &Node) -> Result<&str, MapError> {
    match n {
        Node::Plain(v) | Node::Quoted(v) | Node::Date(v) => Ok(v),
        _ => Err(MapError::InvalidValue),
    }
}
fn journal_id(id: DocumentId) -> Result<Document, MapError> {
    Document::new(JOURNAL, id).map_err(|_| MapError::InvalidValue)
}
fn tag_name(tag: &str, catalog: &tags::Catalog) -> Result<String, MapError> {
    let name = tags::name_key(tag).map_err(|_| MapError::InvalidValue)?;
    Ok(catalog
        .named(&name)
        .and_then(|id| catalog.tags.get(&id))
        .map_or(name, |tag| tag.name.clone()))
}

pub fn from_tree(input: &[(String, Node)], catalog: &tags::Catalog) -> Result<Fields, MapError> {
    if input.len() > MAX_KEYS {
        return Err(MapError::Limit);
    }
    let mut fields = Fields::default();
    let mut keys = BTreeSet::new();
    for (key, node) in input {
        if !key_ok(key) {
            return Err(MapError::InvalidKey);
        }
        if !keys.insert(key) {
            return Err(MapError::DuplicateKey);
        }
        match key.as_str() {
            "id" => {
                fields.id = Some(
                    format!("journal/{}", scalar(node)?)
                        .parse::<Document>()
                        .map_err(|_| MapError::InvalidValue)?
                        .id(),
                )
            }
            "date" => {
                let date = scalar(node)?;
                Value::new("date", date)?;
                fields.date = Some(date.into());
            }
            "tags" => {
                let Node::Sequence(names) = node else {
                    return Err(MapError::InvalidValue);
                };
                fields.tags = names
                    .iter()
                    .map(|n| tag_name(scalar(n)?, catalog))
                    .collect::<Result<BTreeSet<_>, _>>()?
                    .into_iter()
                    .collect();
            }
            "parent" => {
                let parent = Document::parse_markdown(scalar(node)?)
                    .map_err(|_| MapError::InvalidValue)?
                    .filter(|p| p.module() == JOURNAL)
                    .ok_or(MapError::InvalidValue)?;
                fields.parent = Some(parent.id());
            }
            _ => {
                let value = match node {
                    Node::Quoted(s) => Value::new("string", s)?,
                    Node::Date(s) => Value::new("date", s)?,
                    Node::Plain(s) if plain_kind(s) != "yaml" => Value::new(plain_kind(s), s)?,
                    _ => Value::new("yaml", &flow::write(node)?)?,
                };
                fields.meta.insert(key.clone(), value);
            }
        }
    }
    Ok(fields)
}

pub fn to_tree(fields: &Fields) -> Result<Vec<(String, Node)>, MapError> {
    let mut out = Vec::new();
    if let Some(id) = fields.id {
        out.push((
            "id".into(),
            Node::Quoted(format!(
                "{:032x}",
                u128::from_be_bytes(journal_id(id)?.id())
            )),
        ));
    }
    if let Some(date) = &fields.date {
        Value::new("date", date)?;
        out.push(("date".into(), Node::Quoted(date.clone())));
    }
    if !fields.tags.is_empty() {
        out.push((
            "tags".into(),
            Node::Sequence(fields.tags.iter().cloned().map(Node::Quoted).collect()),
        ));
    }
    if let Some(parent) = fields.parent {
        out.push(("parent".into(), Node::Plain(journal_id(parent)?.markdown())));
    }
    for (key, value) in &fields.meta {
        if !key_ok(key) {
            return Err(MapError::InvalidKey);
        }
        if matches!(key.as_str(), "id" | "date" | "tags" | "parent") {
            return Err(MapError::DuplicateKey);
        }
        out.push((key.clone(), value.node()?));
    }
    if out.len() > MAX_KEYS {
        return Err(MapError::Limit);
    }
    Ok(out)
}

mod flow;
