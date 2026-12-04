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
//! Document selection and text operations shared by restricted readers and the CLI.
use super::{DocumentId, Entry, Error, TextAudience, dates};
use crate::stream_v1::ModuleFields;

pub struct Scope<'a> {
    pub module: &'a str,
    pub tag: Option<DocumentId>,
    pub since: Option<&'a str>,
    pub until: Option<&'a str>,
}

impl Scope<'_> {
    pub fn contains(&self, module: &str, entry: &Entry) -> Result<bool, Error> {
        if module != self.module || entry.is_deleted()? {
            return Ok(false);
        }
        let privacy = entry.privacy()?;
        if privacy.hidden_from_ai || privacy.encrypted_only {
            return Ok(false);
        }
        if let Some(tag) = self.tag
            && !entry
                .tag_references()?
                .get(&tag)
                .is_some_and(|(_, present)| *present)
        {
            return Ok(false);
        }
        if self.since.is_some() || self.until.is_some() {
            return Ok(dates::interval(&entry.entry_date()?)?
                .is_some_and(|range| range.overlaps(self.since, self.until)));
        }
        Ok(true)
    }

    pub fn read(
        &self,
        module: &str,
        entry: &Entry,
        rules: &ModuleFields,
        outline: bool,
    ) -> Result<Option<String>, Error> {
        if !self.contains(module, entry)? {
            return Ok(None);
        }
        let text = if module == crate::stream_v1::TAGS {
            Some(super::tags::Tag::read(entry)?.name)
        } else {
            entry.projected_text(module, rules, TextAudience::Ai)?
        };
        Ok(if outline {
            text.map(|s| outline_text(&s))
        } else {
            text
        })
    }
}

fn outline_text(text: &str) -> String {
    use pulldown_cmark::{Event, Parser, Tag, TagEnd};
    let mut parts = Vec::new();
    let mut current = None;
    let mut limit = 0;
    for event in Parser::new(text) {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                current = Some(format!("{} ", "#".repeat(level as usize)));
                limit = usize::MAX;
            }
            Event::Start(Tag::Paragraph) => {
                current = Some(String::new());
                limit = 120;
            }
            Event::End(TagEnd::Paragraph | TagEnd::Heading(_)) => {
                if let Some(part) = current.take() {
                    parts.push(part);
                }
            }
            Event::Text(s) | Event::Code(s) if current.is_some() => {
                let part = current.as_mut().unwrap();
                for c in s.chars().take(limit) {
                    part.push(c);
                    limit -= 1;
                }
            }
            Event::SoftBreak | Event::HardBreak if limit > 0 => {
                if let Some(part) = &mut current {
                    part.push(' ');
                    limit -= 1;
                }
            }
            _ => {}
        }
    }
    parts.join("\n")
}

/// Count overlapping matches as ambiguous. Entry::splice uses Unicode scalar offsets.
pub fn replace_unique(entry: &mut Entry, find: &str, replacement: &str) -> Result<(), Error> {
    let text = entry.markdown();
    let first = find.chars().next().ok_or(Error::InvalidPosition)?;
    let start = text.find(find).ok_or(Error::InvalidPosition)?;
    if text[start + first.len_utf8()..].contains(find) {
        return Err(Error::InvalidPosition);
    }
    entry.splice(
        text[..start].chars().count(),
        find.chars().count(),
        replacement,
    )
}
