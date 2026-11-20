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
//! Limits every profile applies to one record.
use privatale_core::documents::Budget;
/// Per-record limits. A record may exceed the 1 MiB inline item limit: its
/// items then travel as blobs (STO-06). Text always fits one IPC frame.
pub const BUDGET: Budget = Budget {
    encoded_bytes: 8 * 1024 * 1024,
    text_bytes: 1536 * 1024,
};
