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
//! Upgrade existing module data before recording the account format floor.
use crate::{format_v1, stream_v1};

pub const REQUIRED: u32 = format_v1::CONTACT_LINKS;

pub fn sync_floor(read_only: bool) -> u32 {
    if read_only { 0 } else { REQUIRED }
}

pub fn link_floor(source: u32) -> u32 {
    source.max(REQUIRED)
}

pub enum Step {
    JournalTags,
    Module(&'static str),
}

/// The host opens each store on demand. A fatal error stops the sequence
/// before the floor is returned. Unlock can report an unavailable module and
/// continue, while a staged restore must finish every included module.
pub fn run<E>(mut apply: impl FnMut(Step) -> Result<(), E>) -> Result<u32, E> {
    apply(Step::JournalTags)?;
    apply(Step::Module(stream_v1::FINANCE))?;
    apply(Step::Module(stream_v1::CONTACTS))?;
    Ok(REQUIRED)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    PendingTags(&'static str),
    Unavailable(&'static str, &'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Unlock {
    pub required: u32,
    pub journal_done: bool,
    pub notices: Vec<Notice>,
}

/// Journal failure aborts unlock. Pending conversions keep their durable
/// cursors. A broken optional module must not block the independent journal.
/// Even partial upgrades need the new floor to fence out old writers.
pub fn unlock(
    mut apply: impl FnMut(Step) -> Result<bool, &'static str>,
) -> Result<Unlock, &'static str> {
    let mut notices = Vec::new();
    let mut journal_done = false;
    let required = run(|step| -> Result<(), &'static str> {
        match step {
            Step::JournalTags => {
                journal_done = apply(step)?;
                if !journal_done {
                    notices.push(Notice::PendingTags(stream_v1::JOURNAL));
                }
            }
            Step::Module(label) => match apply(step) {
                Ok(true) | Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => (),
                Ok(false) => notices.push(Notice::PendingTags(label)),
                Err(code) => notices.push(Notice::Unavailable(label, code)),
            },
        }
        Ok(())
    })?;
    Ok(Unlock {
        required,
        journal_done,
        notices,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Floor {
    Remember,
    Publish,
    Unchanged,
}

/// Local profiles remember the floor directly. A confirmed account retries
/// publication while its last observed floor is too low.
pub fn floor_action<E>(
    required: u32,
    pending_recovery: Option<bool>,
    known: impl FnOnce() -> Result<u32, E>,
) -> Result<Floor, E> {
    Ok(match pending_recovery {
        None => Floor::Remember,
        Some(false) if known()? < required => Floor::Publish,
        Some(_) => Floor::Unchanged,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn optional_failures_keep_the_floor_but_journal_failure_stops_unlock() {
        assert_eq!(unlock(|_| Err("E_STORE")), Err("E_STORE"));
        let result = unlock(|step| match step {
            Step::JournalTags => Ok(false),
            Step::Module(stream_v1::FINANCE) => Err("E_STORE"),
            Step::Module(stream_v1::CONTACTS) => Err("E_MODULE_RELEASED"),
            _ => panic!("unexpected module"),
        })
        .unwrap();
        assert!(!result.journal_done);
        assert_eq!(
            result.notices,
            [
                Notice::PendingTags("journal"),
                Notice::Unavailable("finance", "E_STORE")
            ]
        );
        assert_eq!(result.required, sync_floor(false));
        assert_eq!(sync_floor(true), 0);
        assert_eq!(link_floor(0), REQUIRED);
        assert_eq!(link_floor(REQUIRED + 1), REQUIRED + 1);
    }

    #[test]
    fn only_a_finished_sequence_yields_the_floor() {
        let run_until = |stop| {
            let mut labels = Vec::new();
            let floor = run(|step| {
                let label = match step {
                    Step::JournalTags => "journal",
                    Step::Module(label) => label,
                };
                labels.push(label);
                if label == stop { Err(()) } else { Ok(()) }
            });
            (labels, floor)
        };
        assert_eq!(run_until("finance"), (vec!["journal", "finance"], Err(())));
        assert_eq!(
            run_until(""),
            (vec!["journal", "finance", "contacts"], Ok(REQUIRED))
        );
        for (pending, known, expected) in [
            (None, None, Floor::Remember),
            (Some(true), None, Floor::Unchanged),
            (Some(false), Some(4), Floor::Publish),
            (Some(false), Some(5), Floor::Unchanged),
        ] {
            assert_eq!(
                floor_action(5, pending, || Ok::<_, ()>(known.unwrap())),
                Ok(expected)
            );
        }
    }
}
