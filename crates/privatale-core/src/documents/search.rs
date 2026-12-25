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
//! In-memory journal index. Only the local-search projection enters the index.
mod unicode61;
use super::{
    DocumentId, Entry, Error, TextAudience, dates,
    query::{Predicate, Query},
    tags::{Catalog, Filter},
};
use crate::stream_v1::{JOURNAL, MODULE_FIELDS};
use std::collections::BTreeMap;

pub fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    for c in text.chars() {
        let cp = c as u32;
        let ranges = unicode61::RANGES;
        let index = ranges.partition_point(|&(_, end, _)| end < cp);
        match ranges.get(index) {
            Some(&(first, _, delta)) if first <= cp => {
                if delta != -0x110000 {
                    word.push(
                        char::from_u32((cp as i32 + delta) as u32).expect("unicode61 scalar"),
                    );
                }
            }
            _ if !word.is_empty() => out.push(std::mem::take(&mut word)),
            _ => {}
        }
    }
    if !word.is_empty() {
        out.push(word)
    }
    out
}

pub struct Row {
    terms: Vec<String>,
    date: Option<dates::Interval>,
}
impl Row {
    pub fn project(entry: &Entry) -> Result<Option<Self>, Error> {
        let Some(text) =
            entry.projected_text(JOURNAL, &MODULE_FIELDS, TextAudience::LocalSearch)?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            terms: tokens(&text),
            date: dates::interval(&entry.entry_date()?)?,
        }))
    }
    fn contains(&self, phrase: &[String], prefix: bool) -> bool {
        !phrase.is_empty()
            && self.terms.windows(phrase.len()).any(|window| {
                window
                    .iter()
                    .zip(phrase)
                    .enumerate()
                    .all(|(i, (part, needle))| {
                        if prefix && i + 1 == phrase.len() {
                            part.starts_with(needle)
                        } else {
                            part == needle
                        }
                    })
            })
    }
}
#[derive(Default)]
pub struct Index(BTreeMap<DocumentId, Row>);
impl Index {
    pub fn set(&mut self, id: DocumentId, row: Option<Row>) {
        if let Some(row) = row {
            self.0.insert(id, row);
        } else {
            self.0.remove(&id);
        }
    }
    pub fn query(
        &self,
        q: &Query,
        catalog: Option<&Catalog>,
        mut load: impl FnMut(DocumentId) -> Result<Entry, Error>,
    ) -> Result<Vec<DocumentId>, Error> {
        let conditions = Conditions::new(q, catalog);
        let mut result = vec![];
        for (&id, row) in &self.0 {
            if row.date.is_none() != conditions.undated
                || !conditions.dates.iter().all(|r| {
                    row.date
                        .as_ref()
                        .is_some_and(|d| d.overlaps(Some(&r.start), Some(&r.end)))
                })
            {
                continue;
            }
            if conditions
                .terms
                .iter()
                .any(|(words, prefix, neg)| row.contains(words, *prefix) == *neg)
            {
                continue;
            }
            if conditions.needs_tags() && !conditions.matches_tags(&load(id)?)? {
                continue;
            }
            result.push(id);
            if result.len() == 100 {
                break;
            }
        }
        Ok(result)
    }
}

/// Both backends use the same normalized clauses and tag resolution.
pub(crate) struct Conditions<'a> {
    pub dates: Vec<&'a dates::Interval>,
    pub undated: bool,
    pub terms: Vec<(Vec<String>, bool, bool)>,
    tags: Vec<(Filter, bool)>,
}
impl<'a> Conditions<'a> {
    pub fn new(q: &'a Query, catalog: Option<&Catalog>) -> Self {
        let mut tags = vec![];
        let mut dates = vec![];
        let mut terms = vec![];
        let mut undated = false;
        for t in &q.0 {
            match &t.predicate {
                Predicate::Date(None) => undated = true,
                Predicate::Date(Some(range)) => dates.push(range),
                Predicate::Tag(name) => tags.push((Filter::new(name, catalog), t.negated)),
                Predicate::Prefix(text) | Predicate::Phrase(text) | Predicate::Word(text) => terms
                    .push((
                        tokens(text),
                        matches!(t.predicate, Predicate::Prefix(_)),
                        t.negated,
                    )),
            }
        }

        Self {
            dates,
            undated,
            terms,
            tags,
        }
    }
    pub fn needs_tags(&self) -> bool {
        !self.tags.is_empty()
    }
    pub fn matches_tags(&self, entry: &Entry) -> Result<bool, Error> {
        for (filter, negated) in &self.tags {
            if filter.matches(entry)? == *negated {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
pub(crate) fn literal(words: &[String], prefix: bool) -> String {
    format!(r#""{}"{}"#, words.join(" "), if prefix { "*" } else { "" })
}
