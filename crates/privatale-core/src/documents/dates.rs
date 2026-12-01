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
//! Canonical inclusive bounds for the journal date register.
use super::Error;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Interval {
    pub start: String,
    pub end: String,
}

impl Interval {
    pub fn overlaps(&self, since: Option<&str>, until: Option<&str>) -> bool {
        since.is_none_or(|day| self.end.as_str() >= day)
            && until.is_none_or(|day| self.start.as_str() <= day)
    }
}

/// Order dated entries by their inclusive bounds, then creation time and ID.
/// The sentinel sorts after every ISO day and is private to the ordering key.
pub type JournalDateKey = (String, String, u64, super::DocumentId);

pub fn order_key(date: &str, created: u64, id: super::DocumentId) -> Result<JournalDateKey, Error> {
    let (start, end) = interval(date)?.map_or_else(
        || ("~".into(), "~".into()),
        |range| (range.start, range.end),
    );
    Ok((start, end, created, id))
}

fn month_days(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    }
}

fn bounds(date: &str) -> Result<Interval, Error> {
    let bad = Error::InvalidDate;
    let bytes = date.as_bytes();
    if !matches!(bytes.len(), 4 | 7 | 10)
        || !bytes.iter().enumerate().all(|(i, b)| match i {
            4 | 7 => *b == b'-',
            _ => b.is_ascii_digit(),
        })
    {
        return Err(bad);
    }
    let year: u32 = date[..4].parse().map_err(|_| bad)?;
    if year == 0 {
        return Err(bad);
    }
    if bytes.len() == 4 {
        return Ok(Interval {
            start: format!("{date}-01-01"),
            end: format!("{date}-12-31"),
        });
    }
    let month = date[5..7].parse().map_err(|_| bad)?;
    let last = month_days(year, month);
    if last == 0 {
        return Err(bad);
    }
    if bytes.len() == 7 {
        return Ok(Interval {
            start: format!("{date}-01"),
            end: format!("{date}-{last:02}"),
        });
    }
    let day = date[8..].parse().map_err(|_| bad)?;
    if !(1..=last).contains(&day) {
        return Err(bad);
    }
    Ok(Interval {
        start: date.into(),
        end: date.into(),
    })
}

/// Existing callers that require an exact calendar day retain their contract.
pub fn valid_date(date: &str) -> bool {
    date.len() == 10 && bounds(date).is_ok()
}

pub fn interval(date: &str) -> Result<Option<Interval>, Error> {
    if date.is_empty() {
        return Ok(None);
    }
    let Some((first, last)) = date.split_once('/') else {
        return bounds(date).map(Some);
    };
    let start = bounds(first)?.start;
    let end = bounds(last)?.end;
    if end < start {
        return Err(Error::InvalidDate);
    }
    Ok(Some(Interval { start, end }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_ranges_include_the_last_day_at_each_precision() {
        for (value, start, end) in [
            ("2005", "2005-01-01", "2005-12-31"),
            ("2005-06", "2005-06-01", "2005-06-30"),
            ("2005-06-12", "2005-06-12", "2005-06-12"),
            ("2000/2010", "2000-01-01", "2010-12-31"),
            ("2000-02-29/2000-02", "2000-02-29", "2000-02-29"),
        ] {
            let r = interval(value).unwrap().unwrap();
            assert_eq!((r.start.as_str(), r.end.as_str()), (start, end));
            assert!(r.overlaps(Some(end), Some(end)));
        }
        assert_eq!(interval(""), Ok(None));
        for value in [
            "2010/2000",
            "2005-13",
            "2005/",
            "/2005",
            "2005/2006/2007",
            "1900-02-29",
            "0000",
            "🦀",
        ] {
            assert_eq!(interval(value), Err(Error::InvalidDate));
        }
    }
}
