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
//! Only the canonical flow notation stored in a metadata register is read here.
//! File-level YAML parsing belongs to the importer.
use super::{BTreeMap, MAX_DEPTH, MAX_VALUE, MapError, Node, key_ok, plain_kind};
use std::fmt::Write;

fn quote(text: &str, out: &mut String) -> Result<(), MapError> {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                write!(out, "\\u{:04x}", c as u32).unwrap();
            }
            _ => out.push(c),
        }
        if out.len() > MAX_VALUE {
            return Err(MapError::Limit);
        }
    }
    out.push('"');
    Ok(())
}

pub(super) fn write(node: &Node) -> Result<String, MapError> {
    let mut out = String::new();
    emit(node, &mut out, 0)?;
    Ok(out)
}

fn emit(node: &Node, out: &mut String, depth: usize) -> Result<(), MapError> {
    if depth > MAX_DEPTH || out.len() > MAX_VALUE {
        return Err(MapError::Limit);
    }
    match node {
        Node::Quoted(s) => quote(s, out)?,
        Node::Plain(s) => match plain_kind(s) {
            "string" => quote(s, out)?,
            "ref" if s.contains([',', ']', '}', '[', '{']) => quote(s, out)?,
            _ if matches!(s.as_str(), "~" | "Null" | "NULL") => out.push_str("null"),
            _ => out.push_str(s),
        },
        Node::Date(s) => {
            if !super::dates::interval(s).is_ok_and(|d| d.is_some()) {
                return Err(MapError::InvalidValue);
            }
            out.push_str(s);
        }
        Node::Sequence(seq) => {
            out.push('[');
            for (i, n) in seq.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                emit(n, out, depth + 1)?;
            }
            out.push(']');
        }
        Node::Mapping(entries) => {
            if entries.len() > super::MAX_KEYS {
                return Err(MapError::Limit);
            }
            let mut sorted = BTreeMap::new();
            for (k, v) in entries {
                if !key_ok(k) {
                    return Err(MapError::InvalidKey);
                }
                if sorted.insert(k, v).is_some() {
                    return Err(MapError::DuplicateKey);
                }
            }
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(", ")
                }
                quote(k, out)?;
                out.push_str(": ");
                emit(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    if out.len() > MAX_VALUE {
        Err(MapError::Limit)
    } else {
        Ok(())
    }
}

pub(super) fn parse(text: &str) -> Result<Node, MapError> {
    if text.len() > MAX_VALUE {
        return Err(MapError::Limit);
    }
    let mut rest = text;
    let node = read(&mut rest, 0)?;
    if rest.is_empty() {
        Ok(node)
    } else {
        Err(MapError::InvalidValue)
    }
}

fn take(rest: &mut &str, token: &str) -> bool {
    if let Some(after) = rest.strip_prefix(token) {
        *rest = after;
        true
    } else {
        false
    }
}
fn next(rest: &mut &str) -> Result<char, MapError> {
    let c = rest.chars().next().ok_or(MapError::InvalidValue)?;
    *rest = &rest[c.len_utf8()..];
    Ok(c)
}
fn quoted(rest: &mut &str) -> Result<String, MapError> {
    if !take(rest, "\"") {
        return Err(MapError::InvalidValue);
    }
    let mut s = String::new();
    loop {
        let c = next(rest)?;
        match c {
            '"' => return Ok(s),
            '\\' => s.push(match next(rest)? {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                c @ ('"' | '\\') => c,
                'u' => {
                    let digits = rest.get(..4).ok_or(MapError::InvalidValue)?;
                    let code =
                        u32::from_str_radix(digits, 16).map_err(|_| MapError::InvalidValue)?;
                    *rest = &rest[4..];
                    char::from_u32(code).ok_or(MapError::InvalidValue)?
                }
                _ => return Err(MapError::InvalidValue),
            }),
            c if c.is_control() => return Err(MapError::InvalidValue),
            _ => s.push(c),
        }
    }
}
fn read(rest: &mut &str, depth: usize) -> Result<Node, MapError> {
    if depth > MAX_DEPTH {
        return Err(MapError::Limit);
    }
    if rest.starts_with('"') {
        return quoted(rest).map(Node::Quoted);
    }
    if take(rest, "[") {
        let mut items = Vec::new();
        if !take(rest, "]") {
            loop {
                items.push(read(rest, depth + 1)?);
                if take(rest, "]") {
                    break;
                }
                if !take(rest, ", ") {
                    return Err(MapError::InvalidValue);
                }
            }
        }
        return Ok(Node::Sequence(items));
    }
    if take(rest, "{") {
        let mut items = Vec::new();
        if !take(rest, "}") {
            loop {
                let k = quoted(rest)?;
                if !take(rest, ": ") {
                    return Err(MapError::InvalidValue);
                }
                items.push((k, read(rest, depth + 1)?));
                if take(rest, "}") {
                    break;
                }
                if !take(rest, ", ") {
                    return Err(MapError::InvalidValue);
                }
            }
        }
        return Ok(Node::Mapping(items));
    }
    let end = rest.find([',', ']', '}']).unwrap_or(rest.len());
    let token = &rest[..end];
    if token.is_empty() || plain_kind(token) == "string" {
        return Err(MapError::InvalidValue);
    }
    *rest = &rest[end..];
    Ok(Node::Plain(token.into()))
}
