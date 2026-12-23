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

//! Line-oriented adapter for the loopback TLS host check. No network listener.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use privatale_sync::sync_v1::server::MemoryServer;
    use std::io::{self, BufRead, Write};

    let mut server = MemoryServer::new();
    let mut revoke_file = std::env::var_os("B32_TEST_REVOKE_FILE").map(std::path::PathBuf::from);
    let quota_file = std::env::var_os("B32_TEST_QUOTA_FILE");
    let mut owner = [7; 16];
    for token_file in std::env::args_os().skip(1) {
        if token_file == "--other-owner" {
            owner = [8; 16];
            continue;
        }
        let token = std::fs::read_to_string(token_file)?;
        server.issue_session(owner, &token);
    }
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let (method, path, token, body): (String, String, String, Vec<u8>) =
            serde_json::from_str(&line?)?;
        if let Some(path) = &revoke_file
            && path.exists()
        {
            server.revoke_session(&std::fs::read_to_string(path)?);
            revoke_file = None;
        }
        if let Some(path) = &quota_file {
            let quota = std::fs::read_to_string(path)?.trim().parse()?;
            if !server.set_quota([7; 16], quota) {
                return Err("invalid test quota".into());
            }
        }
        let reply = server.handle(&method, &path, Some(&token), &body);
        serde_json::to_writer(&mut output, &(reply.status, reply.body))?;
        writeln!(output)?;
        output.flush()?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("The B3.2 host fixture requires Linux.");
    std::process::exit(1);
}
