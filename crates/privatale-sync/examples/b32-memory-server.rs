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
    for token_file in std::env::args_os().skip(1) {
        let token = std::fs::read_to_string(token_file)?;
        server.issue_session([7; 16], &token);
    }
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let (method, path, token, body): (String, String, String, Vec<u8>) =
            serde_json::from_str(&line?)?;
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
