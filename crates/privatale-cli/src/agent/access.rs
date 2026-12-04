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
use super::*;
use crate::access::{Arguments, Command, GrantSpec};
use privatale_core::{
    documents::{
        ai_access, dates,
        query::{Predicate, Query},
        tags::{Catalog, Filter},
    },
    native_store::{AccessAudit, AccessGrant, AccessProposal, AccessTool},
    references::Document,
    stream_v1::{CONTACTS, FINANCE, JOURNAL, MODULE_FIELDS, TAGS},
};
use serde_json::{Value, json};

const TOOLS: [AccessTool; 4] = [
    AccessTool::Find,
    AccessTool::Read,
    AccessTool::ProposeEntry,
    AccessTool::ProposeEdit,
];

fn create(a: &Active, spec: GrantSpec, now: i64) -> Result<Value> {
    if !matches!(spec.module.as_str(), JOURNAL | CONTACTS | FINANCE | TAGS)
        || spec.tools.is_empty()
        || !(1..=90 * 86400).contains(&spec.seconds)
        || spec
            .since
            .iter()
            .chain(&spec.until)
            .any(|s| !dates::valid_date(s))
        || spec
            .since
            .as_ref()
            .zip(spec.until.as_ref())
            .is_some_and(|(lo, hi)| lo > hi)
    {
        return Err("E_USAGE");
    }
    let mut tools = 0;
    for tool in spec.tools {
        if tools & tool.bit() != 0
            || (spec.module != JOURNAL
                && matches!(tool, AccessTool::ProposeEdit | AccessTool::ProposeEntry))
        {
            return Err("E_USAGE");
        }
        tools |= tool.bit();
    }
    let g = AccessGrant {
        id: crate::hex(&crate::uuid()?),
        module: spec.module,
        tag: spec.tag.as_deref().map(crate::id).transpose()?,
        since: spec.since,
        until: spec.until,
        expires: now + spec.seconds as i64,
        tools,
        revoked: false,
    };
    a.store.create_grant(&g).safe("E_STORE")?;
    Ok(json!(g.id))
}

fn grant(a: &Active, id: &str) -> Result<AccessGrant> {
    a.store.access_grant(id).safe("E_STORE")?.ok_or("E_GRANT")
}

fn session_check(a: &Active, session: Option<&str>) -> Result<()> {
    if session.is_some_and(|s| s != a.unlock_session) {
        return Err("E_LOCKED");
    }
    Ok(())
}

pub(super) fn execute(p: &Paths, c: &Config, a: &mut Active, r: &Request) -> Result<Reply> {
    let cmd: Command = serde_json::from_str(&r.body).safe("E_USAGE")?;
    let now = i64::try_from(now_ms()? / 1000).safe("E_CLOCK")?;
    let value = match cmd {
        Command::Grant(spec) => create(a, spec, now)?,
        Command::Grants => json!(a.store.grants().safe("E_STORE")?),
        Command::Revoke { grant } => {
            if !a.store.revoke_grant(&grant).safe("E_STORE")? {
                return Err("E_GRANT");
            }
            json!("revoked")
        }
        Command::Log { grant } => json!(a.store.access_log(grant.as_deref()).safe("E_STORE")?),
        Command::Proposals => json!(a.store.proposals(None).safe("E_STORE")?),
        Command::Preview { n } => json!(proposal(a, n)?),
        Command::Reject { n } => {
            if !a.store.reject_proposal(n).safe("E_STORE")? {
                return Err("E_PROPOSAL");
            }
            json!("rejected")
        }
        Command::Accept { n } => accept(a, n, now)?,
        Command::Tools { grant: id, session } => {
            session_check(a, session.as_deref())?;
            let g = grant(a, &id)?;
            if g.revoked || g.expires <= now {
                return Err("E_GRANT");
            }
            json!({"session":a.unlock_session,"tools":TOOLS.into_iter().filter(|t|g.permits(*t,now)).collect::<Vec<_>>()})
        }
        Command::Call {
            grant: id,
            session,
            tool,
            arguments,
        } => {
            session_check(a, session.as_deref())?;
            let target = arguments
                .reference
                .as_deref()
                .and_then(|s| s.parse::<Document>().ok())
                .map(|d| d.id());
            let reason = arguments.reason.trim();
            let valid_reason = !reason.is_empty()
                && reason.chars().count() <= 300
                && !reason.chars().any(char::is_control);
            let parsed = TOOLS.into_iter().find(|t| t.name() == tool);
            let result = (|| {
                let t = parsed.ok_or("E_GRANT")?;
                let g = grant(a, &id)?;
                if !g.permits(t, now) {
                    return Err("E_GRANT");
                }
                if !valid_reason {
                    return Err("E_REASON");
                }
                if !arguments.valid_for(t, session.is_none()) {
                    return Err("E_USAGE");
                }
                call(p, c, a, &g, t, &arguments)
            })();
            let mut audit = AccessAudit {
                time: now,
                grant: if crate::id(&id).is_ok() {
                    id
                } else {
                    String::new()
                },
                tool: parsed.map_or("unknown", AccessTool::name).into(),
                doc: target,
                reason: if valid_reason {
                    reason.into()
                } else {
                    String::new()
                },
                result: result.as_ref().err().copied().unwrap_or("ok").into(),
            };
            match result {
                Ok(Outcome::Proposal {
                    id,
                    revision,
                    payload,
                }) => {
                    audit.doc = Some(id);
                    let n = a
                        .store
                        .propose(&audit, revision, &payload)
                        .safe("E_STORE")?;
                    json!({"proposal":n})
                }
                Ok(Outcome::View(value)) => {
                    a.store.audit_call(&audit).safe("E_STORE")?;
                    value
                }
                Err(error) => {
                    a.store.audit_call(&audit).safe("E_STORE")?;
                    return Err(error);
                }
            }
        }
    };
    a.last = Instant::now();
    Ok(Reply::success(value.to_string()))
}

fn proposal(a: &Active, n: i64) -> Result<AccessProposal> {
    a.store
        .proposals(Some(n))
        .safe("E_STORE")?
        .pop()
        .filter(|p| p.status == "pending")
        .ok_or("E_PROPOSAL")
}

fn entry_for_proposal(
    a: &Active,
    g: &AccessGrant,
    t: AccessTool,
    id: [u8; 16],
    args: &Arguments,
    revision: Option<u64>,
) -> Result<Entry> {
    if g.module != JOURNAL {
        return Err("E_GRANT");
    }
    let mut entry = match t {
        AccessTool::ProposeEntry => {
            let mut entry = Entry::create(
                id,
                1,
                a.store.replica(),
                BUDGET,
                now_ms()? / 1000,
                args.date.as_deref().unwrap_or(""),
                args.markdown.as_deref().ok_or("E_USAGE")?,
            )
            .safe("E_DOCUMENT")?;
            if let Some(tag) = g.tag {
                entry.set_tag_id(tag, true).safe("E_DOCUMENT")?;
            }
            entry
        }
        AccessTool::ProposeEdit => {
            let mut saved = a.store.load(id).safe("E_STORE")?.ok_or("E_GRANT")?;
            if !g
                .scope()
                .contains(JOURNAL, &saved.entry)
                .safe("E_DOCUMENT")?
            {
                return Err("E_GRANT");
            }
            if revision != Some(saved.revision) {
                return Err("E_STALE_REVISION");
            }
            ai_access::replace_unique(
                &mut saved.entry,
                args.find.as_deref().ok_or("E_USAGE")?,
                args.replace.as_deref().ok_or("E_USAGE")?,
            )
            .map_err(|e| {
                if e == privatale_core::documents::Error::InvalidPosition {
                    "E_FIND_MATCH"
                } else {
                    "E_DOCUMENT"
                }
            })?;
            saved.entry
        }
        _ => return Err("E_USAGE"),
    };
    if !g.scope().contains(JOURNAL, &entry).safe("E_DOCUMENT")? {
        return Err("E_GRANT");
    }
    entry.edit_at(now_ms()?, |_| Ok(())).safe("E_DOCUMENT")?;
    Ok(entry)
}
fn accept(a: &mut Active, n: i64, now: i64) -> Result<Value> {
    let p = proposal(a, n)?;
    let g = grant(a, &p.grant)?;
    let t = TOOLS
        .into_iter()
        .find(|t| t.name() == p.tool)
        .ok_or("E_PROPOSAL")?;
    if !g.permits(t, now) {
        return Err("E_GRANT");
    }
    let args: Arguments = serde_json::from_str(&p.payload).safe("E_PROPOSAL")?;
    let entry = entry_for_proposal(a, &g, t, p.doc, &args, p.revision)?;
    let (key, v) = a.ring.current(a.keys.amk());
    a.store
        .commit_proposal(n, &entry, p.revision, key, v)
        .map_err(|e| profile::store_error(e, "E_STORE"))?;
    Ok(json!("accepted"))
}

enum Outcome {
    View(Value),
    Proposal {
        id: [u8; 16],
        revision: Option<u64>,
        payload: String,
    },
}

fn call(
    p: &Paths,
    c: &Config,
    a: &Active,
    g: &AccessGrant,
    t: AccessTool,
    args: &Arguments,
) -> Result<Outcome> {
    let module;
    let store = if g.module == JOURNAL {
        &a.store
    } else {
        module = readonly_module(p, c, a, &g.module, module_stream(c, a, &g.module)?)?;
        &module
    };
    if t == AccessTool::Find {
        let catalog = tags::load_catalog(p, c, a, true)?;
        let query = args
            .query
            .as_deref()
            .map(Query::parse)
            .transpose()
            .map_err(|_| "E_QUERY")?;
        let mut rows = Vec::new();
        let indexed_query = query.as_ref().filter(|_| g.module == JOURNAL);
        let candidates = match indexed_query {
            Some(q) => store.search_query_where(q, catalog.as_ref(), |id| {
                let Some(item) = store.load(id)? else {
                    return Ok(false);
                };
                g.scope()
                    .contains(&g.module, &item.entry)
                    .map_err(|_| privatale_core::native_store::Error::InvalidDocument)
            }),
            None => store.document_ids(100_000),
        }
        .safe("E_STORE")?;
        // A module query searches only the projected fields visible to this grant.
        // Match with the same SQLite FTS5 tokenizer as the journal.
        let fts = if query.is_some() && indexed_query.is_none() {
            let db = rusqlite::Connection::open_in_memory().safe("E_STORE")?;
            db.execute_batch(
                "PRAGMA temp_store=MEMORY; CREATE VIRTUAL TABLE body USING fts5(text)",
            )
            .safe("E_STORE")?;
            Some(db)
        } else {
            None
        };
        for id in candidates {
            let Some(item) = store.load(id).safe("E_STORE")? else {
                continue;
            };
            let Some(text) = g
                .scope()
                .read(&g.module, &item.entry, &MODULE_FIELDS, false)
                .safe("E_DOCUMENT")?
            else {
                continue;
            };
            if let (Some(db), Some(q)) = (&fts, &query)
                && !matches_query(db, q, &item.entry, &text, catalog.as_ref())?
            {
                continue;
            }
            let tags = item
                .entry
                .tag_references()
                .safe("E_DOCUMENT")?
                .into_iter()
                .filter(|(_, (_, present))| *present)
                .filter_map(|(id, _)| catalog.as_ref()?.tags.get(&id).map(|t| t.name.clone()))
                .collect::<Vec<_>>();
            rows.push(json!({"reference":format!("{}/{}",g.module,crate::hex(&id)), "date":item.entry.entry_date().safe("E_DOCUMENT")?,"tags":tags}));
            if query.is_some() && rows.len() == 100 {
                break;
            }
        }
        return Ok(Outcome::View(json!(rows)));
    }
    let (id, revision) = if t == AccessTool::ProposeEntry {
        (crate::uuid()?, None)
    } else {
        let d = args
            .reference
            .as_deref()
            .ok_or("E_GRANT")?
            .parse::<Document>()
            .map_err(|_| "E_GRANT")?;
        if d.module() != g.module {
            return Err("E_GRANT");
        }
        let saved = store.load(d.id()).safe("E_STORE")?.ok_or("E_GRANT")?;
        let outline = match args.mode.as_deref() {
            None | Some("full") => false,
            Some("outline") => true,
            _ => return Err("E_USAGE"),
        };
        let text = g
            .scope()
            .read(&g.module, &saved.entry, &MODULE_FIELDS, outline)
            .safe("E_DOCUMENT")?
            .ok_or("E_GRANT")?;
        if t == AccessTool::Read {
            return Ok(Outcome::View(json!(text)));
        }
        (d.id(), Some(saved.revision))
    };
    entry_for_proposal(a, g, t, id, args, revision)?;
    Ok(Outcome::Proposal {
        id,
        revision,
        payload: serde_json::to_string(args).safe("E_PROTOCOL")?,
    })
}

fn matches_query(
    fts: &rusqlite::Connection,
    q: &Query,
    e: &Entry,
    text: &str,
    catalog: Option<&Catalog>,
) -> Result<bool> {
    let date = dates::interval(&e.entry_date().safe("E_DOCUMENT")?).safe("E_DOCUMENT")?;
    let undated =
        q.0.iter()
            .any(|term| matches!(term.predicate, Predicate::Date(None)));
    if date.is_none() != undated {
        return Ok(false);
    }
    fts.execute("DELETE FROM body", []).safe("E_STORE")?;
    fts.execute("INSERT INTO body(rowid,text) VALUES(1,?)", [text])
        .safe("E_STORE")?;
    for term in &q.0 {
        let found = match &term.predicate {
            Predicate::Tag(name) => Filter::new(name, catalog).matches(e).safe("E_DOCUMENT")?,
            Predicate::Date(range) => match (&date, range) {
                (None, None) => true,
                (Some(d), Some(r)) => d.overlaps(Some(&r.start), Some(&r.end)),
                _ => false,
            },
            predicate => {
                let literal = predicate.fts_literal().ok_or("E_QUERY")?;
                fts.query_row(
                    "SELECT EXISTS(SELECT 1 FROM body WHERE body MATCH ?)",
                    [literal],
                    |r| r.get(0),
                )
                .safe("E_STORE")?
            }
        };
        if found == term.negated {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn module_query_uses_fts_tokens_only_in_the_granted_projection() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE VIRTUAL TABLE body USING fts5(text)")
            .unwrap();
        let entry = Entry::create(
            [3; 16],
            1,
            privatale_core::documents::Replica {
                device_id: [4; 16],
                peer_id: 4,
            },
            BUDGET,
            10,
            "",
            "private canary",
        )
        .unwrap();
        for (query, expected) in [
            (r#"date:none "green kite""#, true),
            (r#"date:none "een kit""#, false),
            ("date:none gr* -canary", true),
            ("gr*", false),
        ] {
            assert_eq!(
                matches_query(
                    &db,
                    &Query::parse(query).unwrap(),
                    &entry,
                    "Green, kite",
                    None
                )
                .unwrap(),
                expected
            );
        }
    }
}
