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
use privatale_core::native_store::AccessTool;
use serde_json::Value;

#[derive(Subcommand)]
pub(super) enum Action {
    Grant {
        #[arg(long)]
        module: String,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long,value_parser=duration_seconds)]
        expires: u64,
        #[arg(long,required=true,value_delimiter=',', value_parser=tool)]
        tools: Vec<AccessTool>,
        #[arg(long)]
        yes: bool,
    },
    Grants,
    Revoke {
        id: String,
    },
    Log {
        #[arg(long)]
        grant: Option<String>,
    },
    Proposals,
    Accept {
        n: i64,
        #[arg(long)]
        yes: bool,
    },
    Reject {
        n: i64,
    },
    Serve {
        #[arg(long)]
        grant: String,
    },
}

fn tool(s: &str) -> std::result::Result<AccessTool, String> {
    serde_json::from_value(Value::String(s.into())).map_err(|_| "unknown tool".into())
}
fn duration_seconds(s: &str) -> std::result::Result<u64, String> {
    let (value, unit) = s
        .split_at_checked(s.len().saturating_sub(1))
        .ok_or("invalid duration")?;
    let unit = match unit {
        "d" => 86400,
        "h" => 3600,
        "m" => 60,
        "s" => 1,
        _ => return Err("use d, h, m or s".into()),
    };
    value
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(unit))
        .filter(|n| (1..=90 * 86400).contains(n))
        .ok_or("duration outside 1s–90d".into())
}
pub(super) fn exchange(p: &Paths, cmd: &Command) -> Result<Value> {
    let mut r = Request::new("mcp");
    r.body = serde_json::to_string(cmd).safe("E_PROTOCOL")?;
    let reply = request(p, r)?;
    check(&reply)?;
    serde_json::from_str(&reply.body).safe("E_PROTOCOL")
}

fn confirm(message: &str, yes: bool) -> Result<()> {
    eprintln!("{message}");
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err("E_CONFIRM");
    }
    eprint!("Type yes to confirm: ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).safe("E_INPUT")?;
    if line.trim() == "yes" {
        Ok(())
    } else {
        Err("E_CONFIRM")
    }
}
pub(super) fn manage(p: &Paths, action: Action, json: bool) -> Result<()> {
    let cmd = match action {
        Action::Grant {
            module,
            tag,
            since,
            until,
            expires,
            tools,
            yes,
        } => {
            if tools.is_empty() {
                return Err("E_USAGE");
            }
            confirm(
                "Granting access lets the AI application and its model receive readable profile data outside Privatale.",
                yes,
            )?;
            Command::Grant(GrantSpec {
                module,
                tag,
                since,
                until,
                seconds: expires,
                tools,
            })
        }
        Action::Grants => Command::Grants,
        Action::Revoke { id } => Command::Revoke { grant: id },
        Action::Log { grant } => Command::Log { grant },
        Action::Proposals => Command::Proposals,
        Action::Reject { n } => Command::Reject { n },
        Action::Accept { n, yes } => {
            let preview = exchange(p, &Command::Preview { n })?;
            eprintln!("{preview}");
            confirm("Apply this proposal to the local journal?", yes)?;
            Command::Accept { n }
        }
        Action::Serve { grant } => return super::mcp::serve(p, &grant),
    };
    let value = exchange(p, &cmd)?;
    if json {
        return output(&format!("{value}\n"));
    }
    output(&format!(
        "{}\n",
        value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned)
    ))
}

pub(super) fn scoped(
    p: &Paths,
    grant: &str,
    tool: &str,
    reference: Option<String>,
    query: Option<String>,
    fd: Option<i32>,
    json: bool,
) -> Result<()> {
    let mut reason = String::new();
    let mut reader: Box<dyn Read> = if let Some(fd) = fd {
        if fd < 3 {
            return Err("E_USAGE");
        }
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup < 0 {
            return Err("E_INPUT");
        }
        Box::new(unsafe { File::from_raw_fd(dup) })
    } else {
        Box::new(std::io::stdin())
    };
    reader
        .by_ref()
        .take(1202)
        .read_to_string(&mut reason)
        .safe("E_INPUT")?;
    if reason.len() > 1201 {
        return Err("E_REASON");
    }
    let reference = reference.map(|s| {
        if s.contains('/') {
            s
        } else {
            format!("journal/{s}")
        }
    });
    let cmd = Command::Call {
        grant: grant.into(),
        session: None,
        tool: tool.into(),
        arguments: Arguments {
            reason,
            reference,
            query,
            ..Default::default()
        },
    };
    let mut value = exchange(p, &cmd)?;
    if tool == "find" {
        super::mcp::Results::default().number(&mut value)?;
    }
    if !json && let Some(s) = value.as_str() {
        return if std::io::stdout().is_terminal() {
            output(&terminal_text(s))
        } else {
            output(s)
        };
    }
    output(&format!("{value}\n"))
}
