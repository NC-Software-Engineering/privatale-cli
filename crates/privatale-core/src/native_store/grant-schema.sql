-- SPDX-License-Identifier: AGPL-3.0-only
-- Copyright (C) 2026 NC Software Engineering
--
-- This file is part of privatale-cli.
--
-- This program is free software: you can redistribute it and/or modify
-- it under the terms of the GNU Affero General Public License as published
-- by the Free Software Foundation, version 3.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
-- GNU Affero General Public License for more details.
--
-- You should have received a copy of the GNU Affero General Public License
-- along with this program. If not, see <https://www.gnu.org/licenses/>.
CREATE TABLE mcp_grant (
    id TEXT PRIMARY KEY NOT NULL,
    module TEXT NOT NULL,
    tag BLOB CHECK(tag IS NULL OR length(tag) = 16),
    since_day TEXT,
    until_day TEXT,
    expires INTEGER NOT NULL,
    tools INTEGER NOT NULL CHECK(tools BETWEEN 1 AND 15),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) WITHOUT ROWID;
CREATE TABLE mcp_audit (
    n INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    doc BLOB,
    reason TEXT NOT NULL,
    result TEXT NOT NULL
);
CREATE INDEX mcp_audit_grant ON mcp_audit(grant_id,n);
CREATE TABLE mcp_proposal (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    grant_id TEXT NOT NULL REFERENCES mcp_grant(id),
    tool TEXT NOT NULL,
    doc BLOB NOT NULL CHECK(length(doc) = 16),
    revision BLOB CHECK(revision IS NULL OR length(revision) = 8),
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
);
