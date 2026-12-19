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
//! Selection and output of a group release. The host checks a module and
//! completes any requested release before reporting its outcome.
use crate::stream_v1::modules;
use serde_json::Value;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Unmarked,
    Cancelled,
    Released,
}

impl Outcome {
    /// A release completes only once the receipt's cleanup transaction commits.
    pub fn after_cleanup<E>(commit: Result<(), E>) -> Result<Self, E> {
        commit.map(|()| Self::Released)
    }

    pub fn member(self) -> Result<Member, &'static str> {
        match self {
            Self::Released => Ok(Member::Released),
            Self::Unmarked | Self::Cancelled => Err("E_RELEASE_PENDING"),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Member {
    Required,
    NotDisabled,
    Ready,
    Released,
    Skipped(&'static str),
}

pub fn group(
    mode: &str,
    selected: &[String],
    mut member: impl FnMut(&str, bool, bool) -> Result<Member, &'static str>,
    mut size: impl FnMut(&str) -> Result<u64, &'static str>,
) -> Result<Value, &'static str> {
    if !matches!(mode, "list" | "sizes" | "all" | "selected" | "sync-one")
        || matches!(mode, "selected" | "sync-one") == selected.is_empty()
        || (mode == "sync-one" && selected.len() != 1)
    {
        return Err("E_PROTOCOL");
    }
    if selected
        .iter()
        .any(|name| !modules().any(|label| label == name))
    {
        return Err("E_NOT_FOUND");
    }
    let mut results = serde_json::Map::new();
    for label in modules() {
        if !selected.is_empty() && !selected.iter().any(|name| name == label) {
            continue;
        }
        let listing = matches!(mode, "list" | "sizes");
        let mut result = match member(label, !listing, mode == "sync-one")? {
            Member::Required if selected.is_empty() => continue,
            Member::Required => {
                serde_json::json!({"status":"skipped","reason":"E_MODULE_REQUIRED"})
            }
            Member::Ready => serde_json::json!({"status":"ready"}),
            Member::Released => serde_json::json!({"status":"released"}),
            Member::NotDisabled if selected.is_empty() => continue,
            Member::NotDisabled => {
                serde_json::json!({"status":"skipped","reason":"not_disabled_here"})
            }
            Member::Skipped(reason)
                if listing
                    && !matches!(
                        reason,
                        "unsent_changes"
                            | "E_RELEASE_MEDIA_PENDING"
                            | "E_RELEASE_PENDING"
                            | "E_RELEASE_IN_PROGRESS"
                    ) =>
            {
                return Err(reason);
            }
            Member::Skipped(reason) => serde_json::json!({"status":"skipped","reason":reason}),
        };
        if mode == "sizes" {
            result["localBytes"] = size(label)?.into();
        }
        results.insert(label.into(), result);
    }
    Ok(Value::Object(results))
}
