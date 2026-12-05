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
//! Typed local agent requests shared by scoped CLI reads and the stdio client.
use privatale_core::native_store::AccessTool;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSpec {
    pub module: String,
    pub tag: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub seconds: u64,
    pub tools: Vec<AccessTool>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Arguments {
    pub reason: String,
    pub query: Option<String>,
    pub reference: Option<String>,
    pub mode: Option<String>,
    pub markdown: Option<String>,
    pub date: Option<String>,
    pub find: Option<String>,
    pub replace: Option<String>,
}

impl Arguments {
    pub fn valid_for(&self, tool: AccessTool, list: bool) -> bool {
        let find = self.find.is_some();
        let replacement = self.replace.is_some();
        let query = self.query.is_some();
        let target = self.reference.is_some();
        let mode = self.mode.is_some();
        let body = self.markdown.is_some();
        let date = self.date.is_some();
        match tool {
            AccessTool::Find => {
                (list || query) && !(target || mode || body || date || find || replacement)
            }
            AccessTool::Read => {
                target
                    && !(query || body || date || find || replacement)
                    && matches!(self.mode.as_deref(), None | Some("full" | "outline"))
            }
            AccessTool::ProposeEntry => body && !(query || target || mode || find || replacement),
            AccessTool::ProposeEdit => {
                target && find && replacement && !(query || mode || body || date)
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Grant(GrantSpec),
    Grants,
    Revoke {
        grant: String,
    },
    Log {
        grant: Option<String>,
    },
    Proposals,
    Preview {
        n: i64,
    },
    Accept {
        n: i64,
    },
    Reject {
        n: i64,
    },
    Tools {
        grant: String,
        session: Option<String>,
    },
    Call {
        grant: String,
        session: Option<String>,
        tool: String,
        arguments: Arguments,
    },
}
