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
use privatale_core::documents::tags::Filter;
use privatale_core::native_store::SyncStore;
use privatale_core::operations::journal;
use serde::{Deserialize, Serialize};

/// The page request as the CLI takes it from its arguments and sends it.
/// The shared operations layer checks it and builds the page.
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

impl Calendar {
    fn request(&self) -> journal::PageRequest {
        journal::PageRequest {
            undated: self.undated,
            tree: self.tree,
            parent: self.parent.clone(),
            since: self.since.clone(),
            until: self.until.clone(),
            tag: self.tag.clone(),
            cursor: self.cursor.clone(),
            limit: self.limit,
        }
    }

    /// The list of a module's records, as the reply body.
    pub fn module_page(&self, store: &SyncStore, filter: Option<&Filter>) -> Result<String> {
        let page = journal::page(store, &self.request(), journal::List::Module, filter)?;
        Ok(serde_json::to_value(page).safe("E_PROTOCOL")?.to_string())
    }
}
