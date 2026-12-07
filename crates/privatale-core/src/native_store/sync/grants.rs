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
//! Local grant, proposal and audit state in the encrypted journal database.
use super::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AccessTool {
    Find = 1,
    Read = 2,
    ProposeEntry = 4,
    ProposeEdit = 8,
}

impl AccessTool {
    pub fn bit(self) -> u8 {
        self as u8
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Find => "find",
            Self::Read => "read",
            Self::ProposeEntry => "propose_entry",
            Self::ProposeEdit => "propose_edit",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AccessGrant {
    pub id: String,
    pub module: String,
    pub tag: Option<DocumentId>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub expires: i64,
    pub tools: u8,
    pub revoked: bool,
}
impl AccessGrant {
    pub fn permits(&self, tool: AccessTool, now: i64) -> bool {
        !self.revoked && now < self.expires && self.tools & tool.bit() != 0
    }
    pub fn scope(&self) -> crate::documents::ai_access::Scope<'_> {
        crate::documents::ai_access::Scope {
            module: &self.module,
            tag: self.tag,
            since: self.since.as_deref(),
            until: self.until.as_deref(),
        }
    }
    fn row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            module: row.get(1)?,
            tag: row.get(2)?,
            since: row.get(3)?,
            until: row.get(4)?,
            expires: row.get(5)?,
            tools: row.get(6)?,
            revoked: row.get(7)?,
        })
    }
}

/// A document ID in results is the same 32 lowercase hexadecimal characters as
/// in every other operation.
fn hex_id<S: serde::Serializer>(id: &DocumentId, serializer: S) -> Result<S::Ok, S::Error> {
    let text: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    serializer.serialize_str(&text)
}

fn hex_optional_id<S: serde::Serializer>(
    id: &Option<DocumentId>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match id {
        Some(id) => hex_id(id, serializer),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Serialize)]
pub struct AccessAudit {
    pub time: i64,
    pub grant: String,
    pub tool: String,
    #[serde(serialize_with = "hex_optional_id")]
    pub doc: Option<DocumentId>,
    pub reason: String,
    pub result: String,
}

#[derive(Debug, Serialize)]
pub struct AccessProposal {
    pub n: i64,
    pub grant: String,
    pub tool: String,
    #[serde(serialize_with = "hex_id")]
    pub doc: DocumentId,
    pub revision: Option<u64>,
    pub payload: String,
    pub status: String,
}

impl SyncStore {
    pub fn create_grant(&self, grant: &AccessGrant) -> Result<(), Error> {
        self.store
            .db
            .execute(
                "INSERT INTO mcp_grant(id,module,tag,since_day,until_day,expires,tools)
             VALUES(?,?,?,?,?,?,?)",
                params![
                    grant.id,
                    grant.module,
                    grant.tag,
                    grant.since,
                    grant.until,
                    grant.expires,
                    grant.tools
                ],
            )
            .map_err(|_| Error::Database)?;
        Ok(())
    }
    pub fn revoke_grant(&self, id: &str) -> Result<bool, Error> {
        self.store
            .db
            .execute("UPDATE mcp_grant SET revoked=1 WHERE id=?", [id])
            .map(|n| n == 1)
            .map_err(|_| Error::Database)
    }
    pub fn access_grant(&self, id: &str) -> Result<Option<AccessGrant>, Error> {
        self.store
            .db
            .query_row(
                "SELECT id,module,tag,since_day,until_day,expires,tools,revoked
             FROM mcp_grant WHERE id=?",
                [id],
                AccessGrant::row,
            )
            .optional()
            .map_err(|_| Error::Database)
    }
    pub fn grants(&self) -> Result<Vec<AccessGrant>, Error> {
        let mut query = self
            .store
            .db
            .prepare(
                "SELECT id,module,tag,since_day,until_day,expires,tools,revoked
             FROM mcp_grant ORDER BY expires,id",
            )
            .map_err(|_| Error::Database)?;
        query
            .query_map([], AccessGrant::row)
            .and_then(|rows| rows.collect())
            .map_err(|_| Error::Database)
    }
    pub fn audit_call(&self, call: &AccessAudit) -> Result<(), Error> {
        insert_audit(&self.store.db, call)
    }
    pub fn access_log(&self, grant: Option<&str>) -> Result<Vec<AccessAudit>, Error> {
        let mut q = self
            .store
            .db
            .prepare(
                "SELECT time,grant_id,tool,doc,reason,result
             FROM mcp_audit WHERE ?1 IS NULL OR grant_id=?1 ORDER BY n",
            )
            .map_err(|_| Error::Database)?;
        q.query_map([grant], |r| {
            Ok(AccessAudit {
                time: r.get(0)?,
                grant: r.get(1)?,
                tool: r.get(2)?,
                doc: r.get(3)?,
                reason: r.get(4)?,
                result: r.get(5)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(|_| Error::Database)
    }
    pub fn propose(
        &mut self,
        call: &AccessAudit,
        revision: Option<u64>,
        payload: &str,
    ) -> Result<i64, Error> {
        let tx = self.store.db.transaction().map_err(|_| Error::Database)?;
        let n=tx.query_row(
            "INSERT INTO mcp_proposal(grant_id,tool,doc,revision,payload) VALUES(?,?,?,?,?) RETURNING n",
            params![call.grant,call.tool,call.doc,revision.map(u64::to_be_bytes),payload], |r|r.get(0)
        ).map_err(|_|Error::Database)?;
        insert_audit(&tx, call)?;
        tx.commit().map_err(|_| Error::Database)?;
        Ok(n)
    }
    pub fn proposals(&self, n: Option<i64>) -> Result<Vec<AccessProposal>, Error> {
        let mut q = self
            .store
            .db
            .prepare(
                "SELECT n,grant_id,tool,doc,revision,payload,status
             FROM mcp_proposal WHERE (?1 IS NULL AND status='pending') OR n=?1 ORDER BY n",
            )
            .map_err(|_| Error::Database)?;
        q.query_map([n], |r| {
            Ok(AccessProposal {
                n: r.get(0)?,
                grant: r.get(1)?,
                tool: r.get(2)?,
                doc: r.get(3)?,
                revision: r.get::<_, Option<[u8; 8]>>(4)?.map(u64::from_be_bytes),
                payload: r.get(5)?,
                status: r.get(6)?,
            })
        })
        .and_then(|rows| rows.collect())
        .map_err(|_| Error::Database)
    }
    pub fn reject_proposal(&self, n: i64) -> Result<bool, Error> {
        self.store
            .db
            .execute(
                "UPDATE mcp_proposal SET status='rejected',payload=''
             WHERE n=? AND status='pending'",
                [n],
            )
            .map(|changed| changed == 1)
            .map_err(|_| Error::Database)
    }
    pub fn commit_proposal(
        &mut self,
        n: i64,
        entry: &Entry,
        revision: Option<u64>,
        key: &[u8; 32],
        version: u32,
    ) -> Result<Commit, Error> {
        self.store.commit_staged(
            entry,
            revision,
            &Ring::new(key, version, &self.keys).in_stream(self.stream),
            self.store.cursor()?,
            Some(n),
            |_| {},
        )
    }
}

fn insert_audit(db: &Connection, call: &AccessAudit) -> Result<(), Error> {
    db.execute(
        "INSERT INTO mcp_audit(time,grant_id,tool,doc,reason,result) VALUES(?,?,?,?,?,?)",
        params![
            call.time,
            call.grant,
            call.tool,
            call.doc,
            call.reason,
            call.result
        ],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
