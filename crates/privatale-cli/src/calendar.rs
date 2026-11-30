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
use privatale_core::native_store::SyncStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Default, Debug, clap::Args, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Calendar {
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

impl Calendar {
    pub fn page(&self, store: &SyncStore) -> Result<String> {
        self.metadata_page(store, false, false)
    }

    pub fn trash_page(&self, store: &SyncStore, account: bool) -> Result<String> {
        self.metadata_page(store, true, account)
    }

    fn metadata_page(&self, store: &SyncStore, trash: bool, account: bool) -> Result<String> {
        let valid = privatale_core::documents::valid_date;
        let limit = usize::from(self.limit.unwrap_or(100));
        if !(1..=1000).contains(&limit)
            || self.since.iter().chain(&self.until).any(|d| !valid(d))
            || matches!((&self.since,&self.until),(Some(a),Some(b)) if a>b)
        {
            return Err("E_USAGE");
        }
        if let Some(cursor) = &self.cursor {
            let (date, id) = cursor.split_once('/').ok_or("E_USAGE")?;
            if !valid(date) || crate::id(id).is_err() || id != id.to_ascii_lowercase() {
                return Err("E_USAGE");
            }
        }
        let mut selected = BTreeMap::new();
        let mut last_id = None;
        loop {
            let batch = store.document_page(last_id).safe("E_STORE")?;
            let Some(last) = batch.last().copied() else {
                break;
            };
            last_id = Some(last);
            for id in batch {
                let saved = store.load(id).safe("E_STORE")?.ok_or("E_STORE")?;
                let date = saved.entry.entry_date().safe("E_DOCUMENT")?;
                if self.since.as_ref().is_some_and(|d| &date < d)
                    || self.until.as_ref().is_some_and(|d| &date > d)
                {
                    continue;
                }
                let id = crate::hex(&id);
                let key = format!("{date}/{id}");
                if self.cursor.as_ref().is_some_and(|c| &key <= c) {
                    continue;
                }
                if let Some(tag) = &self.tag
                    && saved.entry.tags().safe("E_DOCUMENT")?.get(tag) != Some(&true)
                {
                    continue;
                }
                let deleted = saved.entry.is_deleted().safe("E_DOCUMENT")?;
                if trash && !deleted {
                    continue;
                }
                let needs_review = if trash {
                    crate::agent::trash_review_error(store, &saved.entry)?.is_some()
                } else {
                    saved.entry.review().safe("E_DOCUMENT")?.is_some()
                };
                let mut row = serde_json::json!({"id":id,"date":date,"revision":saved.revision,"deleted":deleted,"needsReview":needs_review});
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
                selected.insert(key, row);
                if selected.len() > limit + 1 {
                    selected.pop_last();
                }
            }
        }
        let more = selected.len() > limit;
        if more {
            selected.pop_last();
        }
        let next = selected
            .last_key_value()
            .filter(|_| more)
            .map(|(k, _)| k.clone());
        Ok(serde_json::json!({"items":selected.into_values().collect::<Vec<_>>(),"nextCursor":next}).to_string())
    }
}
