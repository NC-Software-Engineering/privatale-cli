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
//! Line-delimited JSON-RPC on stdin/stdout. Only the local agent opens data stores.
use super::{access::exchange, *};
use crate::access::{Arguments, Command};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::BufRead;

struct Session<'a> {
    paths: &'a Paths,
    grant: &'a str,
    generation: Option<String>,
    results: Results,
}

#[derive(Default)]
pub(super) struct Results {
    numbers: BTreeMap<u64, String>,
    by_reference: BTreeMap<String, u64>,
}

impl Results {
    pub(super) fn number(&mut self, result: &mut Value) -> Result<()> {
        for row in result.as_array_mut().ok_or("E_PROTOCOL")? {
            let reference = row
                .as_object_mut()
                .and_then(|r| r.remove("reference"))
                .ok_or("E_PROTOCOL")?;
            let reference = reference.as_str().ok_or("E_PROTOCOL")?;
            let n = if let Some(n) = self.by_reference.get(reference) {
                *n
            } else {
                if self.numbers.len() >= 100_000 {
                    return Err("E_LIMIT");
                }
                let n = loop {
                    let n = u64::from_be_bytes(crate::random()?) & ((1u64 << 53) - 1);
                    if n != 0 && !self.numbers.contains_key(&n) {
                        break n;
                    }
                };
                self.numbers.insert(n, reference.into());
                self.by_reference.insert(reference.into(), n);
                n
            };
            row["number"] = n.into();
        }
        Ok(())
    }
}

fn schema(name: &str) -> Value {
    let mut props = json!({"reason":{"type":"string","minLength":1,"maxLength":300}});
    let mut required = vec!["reason"];
    let mut field = |key: &'static str, spec: Value, needed: bool| {
        props[key] = spec;
        if needed {
            required.push(key);
        }
    };
    let target = json!({"oneOf":[{"type":"integer","minimum":1},{"type":"string"}]});
    match name {
        "find" => field("query", json!({"type":"string"}), true),
        "read" => {
            field("target", target, true);
            field("mode", json!({"enum":["full","outline"]}), false);
        }
        "propose_entry" => {
            field("markdown", json!({"type":"string"}), true);
            field("date", json!({"type":"string"}), false);
        }
        "propose_edit" => {
            field("target", target, true);
            field("find", json!({"type":"string"}), true);
            field("replace", json!({"type":"string"}), true);
        }
        _ => {}
    }
    json!({"name":name,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
}

impl Session<'_> {
    fn tools(&self) -> Result<Value> {
        exchange(
            self.paths,
            &Command::Tools {
                grant: self.grant.into(),
                session: self.generation.clone(),
            },
        )
    }
    fn handle(&mut self, req: &Value) -> Result<Value> {
        let method = req["method"].as_str().ok_or("E_PROTOCOL")?;
        if method == "initialize" {
            if self.generation.is_some() {
                return Err("E_PROTOCOL");
            }
            if !req["params"]["protocolVersion"].is_string()
                || !req["params"]["capabilities"].is_object()
                || !req["params"]["clientInfo"]["name"].is_string()
                || !req["params"]["clientInfo"]["version"].is_string()
            {
                return Err("E_USAGE");
            }
            let info = self.tools()?;
            self.generation = Some(info["session"].as_str().ok_or("E_PROTOCOL")?.into());
            return Ok(
                json!({"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"privatale","version":env!("CARGO_PKG_VERSION")}}),
            );
        }
        if self.generation.is_none() {
            return Err("E_PROTOCOL");
        }
        match method {
            "ping" => {
                self.tools()?;
                Ok(json!({}))
            }
            "tools/list" => {
                let info = self.tools()?;
                Ok(
                    json!({"tools":info["tools"].as_array().ok_or("E_PROTOCOL")?.iter().filter_map(Value::as_str).map(schema).collect::<Vec<_>>()}),
                )
            }
            "tools/call" => {
                let name = req["params"]["name"].as_str().ok_or("E_USAGE")?;
                let mut args = req["params"]["arguments"]
                    .as_object()
                    .cloned()
                    .unwrap_or_default();
                if args.contains_key("reference") {
                    return Err("E_USAGE");
                }
                if let Some(target) = args.remove("target") {
                    let reference = if let Some(n) = target.as_u64() {
                        self.results.numbers.get(&n).cloned().unwrap_or_default()
                    } else {
                        target.as_str().unwrap_or("").into()
                    };
                    args.insert("reference".into(), json!(reference));
                }
                let arguments: Arguments =
                    serde_json::from_value(Value::Object(args)).safe("E_USAGE")?;
                let mut result = exchange(
                    self.paths,
                    &Command::Call {
                        grant: self.grant.into(),
                        session: self.generation.clone(),
                        tool: name.into(),
                        arguments,
                    },
                )?;
                if name == "find" {
                    self.results.number(&mut result)?;
                }
                let text = result
                    .as_str()
                    .map_or_else(|| result.to_string(), str::to_owned);
                Ok(json!({"content":[{"type":"text","text":text}]}))
            }
            _ => Err("E_COMMAND"),
        }
    }
}

pub(super) fn serve(p: &Paths, grant: &str) -> Result<()> {
    let mut session = Session {
        paths: p,
        grant,
        generation: None,
        results: Results::default(),
    };
    let mut reader = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if reader
            .by_ref()
            .take((secure::MAX_FRAME + 1) as u64)
            .read_until(b'\n', &mut line)
            .safe("E_INPUT")?
            == 0
        {
            return Ok(());
        }
        if line.len() > secure::MAX_FRAME {
            return Err("E_LIMIT");
        }
        let parsed: std::result::Result<Value, _> = serde_json::from_slice(&line);
        let (id, reply, end) = match parsed {
            Err(_) => (
                Value::Null,
                json!({"error":{"code":-32700,"message":"Parse error"}}),
                false,
            ),
            Ok(req) => {
                let id = req.get("id").cloned().unwrap_or(Value::Null);
                if req["jsonrpc"] != "2.0"
                    || !req["method"].is_string()
                    || req
                        .get("id")
                        .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
                {
                    (
                        id,
                        json!({"error":{"code":-32600,"message":"Invalid Request"}}),
                        false,
                    )
                } else if req.get("id").is_none() {
                    continue;
                } else {
                    match session.handle(&req) {
                        Ok(result) => (id, json!({"result":result}), false),
                        Err(code)
                            if req["method"] == "tools/call"
                                && !matches!(code, "E_USAGE" | "E_PROTOCOL") =>
                        {
                            (
                                id,
                                json!({"result":{"isError":true,"content":[{"type":"text","text":code}]}}),
                                code == "E_LOCKED",
                            )
                        }
                        Err(code) => (
                            id,
                            json!({"error":{"code":match code{"E_COMMAND"=>-32601,"E_USAGE"=>-32602,_=>-32000},"message":code}}),
                            code == "E_LOCKED",
                        ),
                    }
                }
            }
        };
        let mut reply = reply;
        reply["id"] = id;
        reply["jsonrpc"] = "2.0".into();
        output(&format!("{reply}\n"))?;
        std::io::stdout().flush().safe("E_OUTPUT")?;
        if end {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_numbers_hide_references_and_belong_to_one_process() {
        let reference = "journal/0123456789abcdef0123456789abcdef";
        let initial = json!([{"reference":reference,"date":"2026","tags":[]}]);
        let mut session = Results::default();
        let mut result = initial.clone();
        session.number(&mut result).unwrap();
        let n = result[0]["number"].as_u64().unwrap();
        assert!(!result.to_string().contains("0123456789abcdef"));
        assert_eq!(session.numbers[&n], reference);
        let mut repeated = initial;
        session.number(&mut repeated).unwrap();
        assert_eq!(repeated, result);
        assert!(!Results::default().numbers.contains_key(&n));
    }
}
