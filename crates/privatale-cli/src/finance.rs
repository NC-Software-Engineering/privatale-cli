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
pub(crate) use privatale_core::documents::finance::{Header, Record, Unit, Version};
use serde::{Deserialize, Serialize};

#[derive(Debug, clap::Subcommand, Serialize, Deserialize)]
pub(crate) enum Command {
    Enable,
    Disable,
    Account {
        name: String,
        #[arg(long)]
        currency: String,
        #[arg(long)]
        scale: u8,
    },
    Income {
        account: String,
        amount: String,
    },
    Expense {
        account: String,
        amount: String,
    },
    Transfer {
        from: String,
        to: String,
        amount: String,
    },
    Show {
        id: String,
    },
    Balance {
        account: String,
    },
    List(crate::calendar::Calendar),
    Correct {
        id: String,
        value: String,
        #[arg(long)]
        base: String,
    },
    Resolve {
        id: String,
        #[arg(long)]
        choose: String,
        #[arg(long, value_delimiter = ',')]
        heads: Vec<String>,
    },
}
