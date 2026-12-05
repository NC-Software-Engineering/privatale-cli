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
//! Conjunctive journal queries. Offsets refer to UTF-8 bytes of the input.
use super::dates::{self, Interval};

#[derive(Debug, PartialEq, Eq)]
pub struct Query(pub Vec<Term>);

#[derive(Debug, PartialEq, Eq)]
pub struct Term {
    pub negated: bool,
    pub predicate: Predicate,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Predicate {
    Word(String),
    Phrase(String),
    Prefix(String),
    Tag(String),
    Date(Option<Interval>),
}

impl Predicate {
    /// Quote text as one FTS5 literal. Only a parsed prefix can add a wildcard.
    pub fn fts_literal(&self) -> Option<String> {
        match self {
            Self::Word(s) | Self::Phrase(s) | Self::Prefix(s) => {
                let mut literal = format!("\"{}\"", s.replace('"', "\"\""));
                if matches!(self, Self::Prefix(_)) {
                    literal.push('*');
                }
                Some(literal)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Empty,
    TooLong,
    Control,
    MissingValue,
    UnknownFilter,
    InvalidDate,
    InvalidWildcard,
    UnclosedQuote,
    UnexpectedCharacter,
    NegatedDate,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ErrorKind,
    pub position: usize,
}

impl Query {
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        use ErrorKind::*;
        let err = |kind, position| ParseError { kind, position };
        if input.len() > 1024 {
            return Err(err(TooLong, 1024));
        }
        if let Some(position) = input.find(|c: char| c.is_control() && !c.is_whitespace()) {
            return Err(err(Control, position));
        }
        let mut terms = Vec::new();
        let mut rest = input.trim_start();
        while !rest.is_empty() {
            let negated = rest.starts_with('-');
            if negated {
                rest = &rest[1..];
            }
            let start = input.len() - rest.len();
            let filter_end = rest
                .find(|c: char| !(c.is_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(rest.len());
            let filter = if filter_end > 0 && rest[filter_end..].starts_with(':') {
                let name = &rest[..filter_end];
                if !matches!(name, "tag" | "date") {
                    return Err(err(UnknownFilter, start));
                }
                if name == "date" && negated {
                    return Err(err(NegatedDate, start - 1));
                }
                rest = &rest[filter_end + 1..];
                Some(name)
            } else {
                None
            };
            let position = input.len() - rest.len();
            let quoted = rest.starts_with('"');
            let mut value = if quoted {
                let mut value = String::new();
                rest = &rest[1..];
                loop {
                    let end = rest.find('"').ok_or(err(UnclosedQuote, position))?;
                    value.push_str(&rest[..end]);
                    rest = &rest[end + 1..];
                    if let Some(more) = rest.strip_prefix('"') {
                        value.push('"');
                        rest = more;
                    } else {
                        break;
                    }
                }
                if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
                    return Err(err(UnexpectedCharacter, input.len() - rest.len()));
                }
                value
            } else {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                let (word, more) = rest.split_at(end);
                if let Some(i) = word.find('"') {
                    return Err(err(UnexpectedCharacter, position + i));
                }
                rest = more;
                word.to_owned()
            };
            if value.trim().is_empty() {
                return Err(err(MissingValue, position));
            }
            let predicate = match filter {
                Some("tag") => Predicate::Tag(value),
                Some("date") => Predicate::Date(if value == "none" {
                    None
                } else {
                    dates::interval(&value).map_err(|_| err(InvalidDate, position))?
                }),
                _ if quoted => Predicate::Phrase(value),
                _ => match value.find('*') {
                    None => Predicate::Word(value),
                    Some(i) if i > 0 && i + 1 == value.len() => {
                        value.pop();
                        Predicate::Prefix(value)
                    }
                    Some(i) => return Err(err(InvalidWildcard, position + i)),
                },
            };
            terms.push(Term { negated, predicate });
            rest = rest.trim_start();
        }
        if terms.is_empty() {
            return Err(err(Empty, 0));
        }
        Ok(Query(terms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_unicode_and_keeps_fts_operators_as_text() {
        use Predicate::*;
        let q = Query::parse(
            "  дом* OR -\"син кит\" tag:\"Моя работа\" -tag:друг date:2000/2010 ^ : NEAR",
        )
        .unwrap();
        assert_eq!(
            q.0.iter().map(|t| t.negated).collect::<Vec<_>>(),
            [false, false, true, false, true, false, false, false, false]
        );
        assert_eq!(
            q.0.into_iter().map(|t| t.predicate).collect::<Vec<_>>(),
            [
                Prefix("дом".into()),
                Word("OR".into()),
                Phrase("син кит".into()),
                Tag("Моя работа".into()),
                Tag("друг".into()),
                Date(dates::interval("2000/2010").unwrap()),
                Word("^".into()),
                Word(":".into()),
                Word("NEAR".into())
            ]
        );
        assert_eq!(
            Query::parse("\"a\"\"b\"").unwrap().0[0].predicate,
            Phrase("a\"b".into())
        );
    }
    #[test]
    fn errors_report_original_byte_offsets() {
        use ErrorKind::*;
        for (text, kind, position) in [
            ("", Empty, 0),
            ("т \"а", UnclosedQuote, 3),
            (" т tag:", MissingValue, 8),
            ("unknown:x", UnknownFilter, 0),
            ("ки*т", InvalidWildcard, 4),
            ("date:2026-13", InvalidDate, 5),
            ("-date:none", NegatedDate, 0),
            ("tag:\"\"", MissingValue, 4),
        ] {
            assert_eq!(Query::parse(text), Err(ParseError { kind, position }));
        }
    }
}
