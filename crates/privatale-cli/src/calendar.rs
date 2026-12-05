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
use crate::{Result, Safe};
use privatale_core::documents::PurgeEligibility;
use privatale_core::documents::dates::{interval, valid_date};
use privatale_core::native_store::JournalDateKey;
use privatale_core::native_store::SyncStore;
use serde::{Deserialize, Serialize};

#[derive(Default, Debug, clap::Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Calendar {
    #[arg(skip)]
    #[serde(default)]
    pub undated: bool,
    #[arg(skip)]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tree: bool,
    #[arg(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub until: Option<String>,
    #[arg(long)]
    pub tag: Option<String>,
    #[arg(long)]
    pub cursor: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=1000))]
    pub limit: Option<u16>,
}

use privatale_core::documents::tags::Filter;

pub(crate) fn add_copy_origin(
    row: &mut serde_json::Value,
    entry: &privatale_core::documents::Entry,
) -> Result<()> {
    if let Some((source, revision)) = entry.copy_origin().safe("E_DOCUMENT")? {
        row["copyOf"] =
            privatale_core::references::Document::new(privatale_core::stream_v1::JOURNAL, source)
                .safe("E_DOCUMENT")?
                .to_string()
                .into();
        row["copyOfRevision"] = revision.into();
    }
    Ok(())
}

impl Calendar {
    pub fn page(&self, store: &SyncStore, filter: Option<&Filter>) -> Result<String> {
        self.metadata_page(store, false, false, false, filter)
    }

    pub fn trash_page(
        &self,
        store: &SyncStore,
        account: bool,
        filter: Option<&Filter>,
    ) -> Result<String> {
        self.metadata_page(store, true, account, false, filter)
    }

    pub fn module_page(&self, store: &SyncStore, filter: Option<&Filter>) -> Result<String> {
        if self.undated
            || self.since.iter().chain(&self.until).any(|s| !valid_date(s))
            || self
                .cursor
                .as_deref()
                .is_some_and(|c| c.split('/').count() != 2)
        {
            return Err("E_USAGE");
        }
        self.metadata_page(store, false, false, true, filter)
    }

    fn metadata_page(
        &self,
        store: &SyncStore,
        trash: bool,
        account: bool,
        module: bool,
        filter: Option<&Filter>,
    ) -> Result<String> {
        if (self.tree || self.parent.is_some()) && (module || trash) {
            return Err("E_USAGE");
        }
        let filter_parent = self.parent.as_deref().map(crate::id).transpose()?;
        let limit = usize::from(self.limit.unwrap_or(100));
        let bound = |v: &str| interval(v).ok().flatten().ok_or("E_USAGE");
        let since = self
            .since
            .as_deref()
            .map(bound)
            .transpose()?
            .map(|d| d.start);
        let until = self.until.as_deref().map(bound).transpose()?.map(|d| d.end);
        if !(1..=1000).contains(&limit)
            || self.undated && (since.is_some() || until.is_some())
            || matches!((&since,&until),(Some(a),Some(b)) if a>b)
        {
            return Err("E_USAGE");
        }
        let legacy = module
            || self
                .cursor
                .as_deref()
                .is_some_and(|c| c.split('/').count() == 2);
        let mut after = self.cursor.as_deref().map(parse_cursor).transpose()?;
        let mut selected = Vec::new();
        let undated = if (trash || self.tree || filter_parent.is_some()) && !self.undated {
            None
        } else {
            Some(self.undated)
        };
        'pages: loop {
            let batch = store
                .journal_date_page_filtered(
                    after.as_ref(),
                    since.as_deref(),
                    until.as_deref(),
                    undated,
                    legacy,
                    filter_parent,
                )
                .safe("E_STORE")?;
            if batch.is_empty() {
                break;
            }
            for key in batch {
                after = Some(key.clone());
                let saved = store.load(key.3).safe("E_STORE")?.ok_or("E_STORE")?;
                let date = saved.entry.entry_date().safe("E_DOCUMENT")?;
                let id = crate::hex(&key.3);
                if let Some(f) = filter {
                    if !f.matches(&saved.entry).safe("E_DOCUMENT")? {
                        continue;
                    }
                } else if let Some(tag) = &self.tag
                    && (privatale_core::references::legacy_contact_tag(tag).is_some()
                        || saved.entry.tags().safe("E_DOCUMENT")?.get(tag) != Some(&true))
                {
                    continue;
                }
                let deleted = saved.entry.is_deleted().safe("E_DOCUMENT")?;
                if (self.tree || filter_parent.is_some()) && deleted {
                    continue;
                }
                if trash && !deleted {
                    continue;
                }
                let needs_review = if trash {
                    crate::agent::trash_review_error(store, &saved.entry)?.is_some()
                } else {
                    saved.entry.review().safe("E_DOCUMENT")?.is_some()
                };
                let mut row = serde_json::json!({"id":id,"date":date,"revision":saved.revision,"deleted":deleted,"needsReview":needs_review});
                if !trash && !module {
                    add_copy_origin(&mut row, &saved.entry)?;
                }
                // Compare at the Unix epoch so an already elapsed deadline
                // remains visible until synchronization actually purges it.
                if account
                    && !needs_review
                    && let PurgeEligibility::Waiting {
                        eligible_at_unix_seconds,
                    } = saved.entry.purge_eligibility(0, false).safe("E_DOCUMENT")?
                {
                    row["purgeEligibleAt"] = eligible_at_unix_seconds.into();
                }
                selected.push((key, row));
                if selected.len() > limit {
                    break 'pages;
                }
            }
        }
        let next = if selected.len() > limit {
            selected.pop();
            selected.last().map(|(key, _)| {
                if legacy {
                    format!("{}/{}", key.0, crate::hex(&key.3))
                } else {
                    cursor(key)
                }
            })
        } else {
            None
        };
        let items = if self.tree {
            tree_page(store, selected)?
        } else {
            selected.into_iter().map(|(_, row)| row).collect()
        };
        Ok(serde_json::json!({"items":items,"nextCursor":next}).to_string())
    }
}

fn tree_page(
    store: &SyncStore,
    selected: Vec<(JournalDateKey, serde_json::Value)>,
) -> Result<Vec<serde_json::Value>> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut rows: BTreeMap<_, _> = selected
        .into_iter()
        .map(|(key, row)| (key.3, row))
        .collect();
    let visible: BTreeSet<_> = rows.keys().copied().collect();
    let mut nodes = BTreeMap::new();
    let mut visited = BTreeSet::new();
    for &id in &visible {
        let mut next = Some(id);
        while let Some(id) = next {
            if !visited.insert(id) {
                break;
            }
            let Some(node) = store.journal_node(id).safe("E_STORE")? else {
                break;
            };
            nodes.insert(id, node);
            next = node.parent;
        }
    }
    privatale_core::documents::tree::page(&nodes, &visible)
        .into_iter()
        .map(|item| {
            let mut row = rows.remove(&item.id).ok_or("E_STORE")?;
            row["parent"] = item.parent.map(|p| crate::hex(&p)).into();
            row["depth"] = item.depth.into();
            row["storedParent"] = nodes[&item.id].parent.map(|p| crate::hex(&p)).into();
            row["parentState"] = item.parent_state.map(|s| s.as_str()).into();
            Ok(row)
        })
        .collect()
}

fn cursor((start, end, created, id): &JournalDateKey) -> String {
    format!("{start}/{end}/{created}/{}", crate::hex(id))
}

fn parse_cursor(value: &str) -> Result<JournalDateKey> {
    let parts: Vec<_> = value.split('/').collect();
    match parts.as_slice() {
        [start, end, created, id]
            if (valid_date(start) && valid_date(end) && start <= end)
                || (*start == "~" && *end == "~") =>
        {
            Ok((
                (*start).into(),
                (*end).into(),
                created.parse().map_err(|_| "E_USAGE")?,
                crate::id(id).map_err(|_| "E_USAGE")?,
            ))
        }
        [date, id] if valid_date(date) => {
            let id = crate::id(id).map_err(|_| "E_USAGE")?;
            Ok(((*date).into(), (*date).into(), 0, id))
        }
        _ => Err("E_USAGE"),
    }
}
