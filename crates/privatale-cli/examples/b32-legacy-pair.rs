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

//! Build a disposable layout-3 account fixture from a stopped layout-8
//! profile. Only files inside a newly created destination are modified.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use privatale_core::{amk_v1, native_store::local_profile::journal_db_key};
    use rusqlite::Connection;
    use serde::Deserialize;
    use std::{fs, io::BufRead, os::unix::fs::DirBuilderExt, path::PathBuf};
    use zeroize::Zeroizing;

    #[derive(Deserialize)]
    struct Profile {
        owner: [u8; 16],
        store_id: [u8; 16],
        envelope: Vec<u8>,
    }
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let source = args.next().ok_or("missing source")?;
    let dest = args.next().ok_or("missing destination")?;
    let profile: Profile = serde_json::from_slice(&fs::read(source.join("profile.json"))?)?;
    let mut password = Zeroizing::new(String::new());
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
    .map_err(|_| "fixture credential")?;
    let key = journal_db_key(&amk, &profile.owner, &profile.store_id);
    fs::DirBuilder::new().mode(0o700).create(&dest)?;
    for name in ["state.db", "mailbox.db"] {
        fs::copy(source.join("store").join(name), dest.join(name))?;
    }
    let mut db = Connection::open(dest.join("state.db"))?;
    let literal = Zeroizing::new(format!("x'{}'", privatale_sync::hex(&key[..])));
    db.pragma_update(None, "key", literal.as_str())?;
    db.execute(
        "ATTACH DATABASE ?1 AS mailbox KEY ''",
        [dest.join("mailbox.db").to_str().ok_or("fixture path")?],
    )?;
    let tx = db.transaction()?;
    tx.execute_batch(
        "DROP TABLE main.mcp_proposal;
         DROP TABLE main.mcp_audit;
         DROP TABLE main.mcp_grant;
         DROP TABLE main.pending_tag_names;
         DROP TABLE main.journal_dates;
         PRAGMA main.user_version=3;
         PRAGMA mailbox.user_version=3;",
    )?;
    tx.commit()?;
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("Linux-only B32 fixture");
}
