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
//! Route module calls through the same operations as the native agent.
use super::*;
use privatale_core::{
    documents::finance::Unit,
    operations::{contacts as ct, finance as fin},
    stream_v1::{CONTACTS, FINANCE},
};

pub fn run(cmd: &str, v: &V, s: &mut WebStore, k: Key) -> Result<V> {
    let label = if cmd.starts_with("contact-") {
        CONTACTS
    } else {
        FINANCE
    };
    let id = || req(v, "id");
    let date = || req(v, "date");
    let field = || serde_json::from_value(v["field"].clone()).map_err(|_| Code::USAGE);
    let page = || j::PageRequest::parse(&v.get("page").cloned().unwrap_or(json!({})).to_string());
    let sensitive = v["showSensitive"] == true;
    let heads: Vec<String> = if cmd.ends_with("-resolve") {
        serde_json::from_value(v["heads"].clone()).map_err(|_| Code::USAGE)?
    } else {
        vec![]
    };
    let mut tags_store = if matches!(cmd, "finance-list" | "finance-account" | "finance-posting") {
        Some(s.module("tags", Rc::new(Disk("tags")), Box::new(Browser))?)
    } else {
        None
    };
    let result = s.with_module(
        label,
        Rc::new(Disk(label)),
        Box::new(Browser),
        |m| match cmd {
            "contact-create" => ct::create(m, &Browser, k, date()?, req(v, "name")?),
            "contact-show" => ct::show(m, id()?, sensitive),
            "contact-list" => ct::list(m, &page()?, sensitive),
            "contact-set" | "contact-resolve" | "contact-link" | "contact-unlink"
            | "contact-delete" => {
                let edit = match cmd {
                    "contact-set" => ct::Change::Set {
                        field: field()?,
                        value: req(v, "value")?,
                    },
                    "contact-resolve" => ct::Change::Resolve {
                        field: field()?,
                        heads: &heads,
                        choose: req(v, "choose")?,
                    },
                    "contact-link" => ct::Change::Link(req(v, "target")?),
                    "contact-unlink" => ct::Change::Unlink(req(v, "target")?),
                    _ => ct::Change::Delete,
                };
                ct::change(m, &Browser, k, id()?, edit)
            }
            "finance-account" | "finance-posting" => {
                let record = if cmd == "finance-account" {
                    fin::NewRecord::Account {
                        name: req(v, "name")?.into(),
                        unit: Unit {
                            currency: req(v, "currency")?.into(),
                            scale: v["scale"]
                                .as_u64()
                                .and_then(|n| n.try_into().ok())
                                .ok_or(Code::USAGE)?,
                        },
                    }
                } else {
                    fin::NewRecord::Posting {
                        debit: optional(v, "debit")?.map(String::from),
                        credit: optional(v, "credit")?.map(String::from),
                        amount: req(v, "amount")?.into(),
                    }
                };
                fin::create(m, &Browser, k, record, date()?, |e| {
                    if let Some(tag) = optional(v, "tag")? {
                        tags::set_named(
                            tags_store.as_mut().ok_or(Code::STORE)?,
                            &Browser,
                            k,
                            e,
                            tag,
                        )?
                    }
                    Ok(())
                })
            }
            "finance-show" => fin::show(m, id()?, sensitive),
            "finance-list" => fin::list(m, &page()?, sensitive, |tag| {
                Ok(Filter::new(
                    tag,
                    Some(&tags::catalog(
                        tags_store.as_ref().ok_or(Code::STORE)?,
                        false,
                    )?),
                ))
            }),
            "finance-balance" => fin::balance(m, id()?, sensitive),
            "finance-correct" => fin::change(
                m,
                &Browser,
                k,
                id()?,
                fin::Change::Correct {
                    base: req(v, "base")?,
                    value: req(v, "value")?,
                },
            ),
            "finance-resolve" => fin::change(
                m,
                &Browser,
                k,
                id()?,
                fin::Change::Resolve {
                    heads: &heads,
                    choose: req(v, "choose")?,
                },
            ),
            _ => Err(Code::USAGE),
        },
    );
    if let Some(mut tags) = tags_store {
        for event in tags.events().take() {
            s.events().push(event);
        }
    }
    result
}
