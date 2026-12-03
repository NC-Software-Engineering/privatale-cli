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

//! Produce a future account-format record from a disposable headless fixture.
//! Also exercise the client self-revocation API against the B32 fixture.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use privatale_core::{amk_v1, format_v1};
    use privatale_sync::sync_v1::wire::b64_encode;
    use serde::Deserialize;
    use std::io::{BufRead, Write};

    #[derive(Deserialize)]
    struct Profile {
        owner: [u8; 16],
        device: [u8; 16],
        store_id: [u8; 16],
        envelope: Vec<u8>,
    }
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("missing fixture profile")?;
    let mode = args.next().and_then(|s| s.into_string().ok());
    let profile: Profile = serde_json::from_slice(&std::fs::read(path)?)?;
    let mut password = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut password)?;
    let context = amk_v1::Context {
        owner_id: profile.owner,
        envelope_id: profile.store_id,
        format_version: 1,
        amk_version: 1,
    };
    let amk = amk_v1::password_open(
        &context,
        password.trim_end_matches('\n').as_bytes(),
        &profile.envelope,
    )
    .map_err(|_| "fixture password envelope")?;
    if mode.as_deref() == Some("self-revoke") {
        use privatale_sync::sync_v1::{client::Client, http::HttpExchange};
        let server = args
            .next()
            .and_then(|s| s.into_string().ok())
            .ok_or("missing test server")?;
        let ca = std::fs::read(args.next().ok_or("missing fixture CA")?)?;
        let token = zeroize::Zeroizing::new(std::fs::read_to_string(
            args.next().ok_or("missing fixture token")?,
        )?);
        let exchange = HttpExchange::new(&server, &ca).map_err(|_| "fixture TLS")?;
        let mut client = Client::new(exchange, token, profile.device, profile.owner);
        client
            .self_revoke(&amk, 1)
            .map_err(|_| "fixture self-revocation")?;
        return Ok(());
    }
    if mode.as_deref() == Some("read") {
        let wire = args
            .next()
            .and_then(|s| s.into_string().ok())
            .ok_or("missing fixture record")?;
        let bytes =
            privatale_sync::sync_v1::wire::b64_decode(&wire).map_err(|_| "fixture record")?;
        let minimum =
            format_v1::open(&amk, &profile.owner, 1, &bytes).map_err(|_| "fixture record tag")?;
        println!("{minimum}");
        return Ok(());
    }
    let minimum = match mode.as_deref() {
        Some("next") => format_v1::SUPPORTED
            .checked_add(1)
            .ok_or("format overflow")?,
        Some("baseline") => 0,
        _ => return Err("unrecognized fixture format".into()),
    };
    let mut nonce = [0; 24];
    getrandom::fill(&mut nonce).map_err(|_| "fixture nonce")?;
    let sealed = format_v1::seal(&amk, &profile.owner, 1, minimum, &nonce)
        .map_err(|_| "fixture format seal")?;
    std::io::stdout().write_all(b64_encode(&sealed).as_bytes())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("The B32 format fixture requires Linux.");
    std::process::exit(1);
}
