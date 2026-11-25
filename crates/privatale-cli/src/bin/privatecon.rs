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
#[cfg(target_os = "linux")]
fn main() {
    // Never print payload-bearing errors, paths, passwords or panic debug data.
    std::panic::set_hook(Box::new(|_| eprintln!("E_INTERNAL")));
    if let Err(code) = privatale_cli::cli::run_contacts() {
        let (status, hint) = privatale_cli::cli::diagnostic(code);
        if let Some(hint) = hint {
            eprintln!("{hint}");
        }
        eprintln!("{code}");
        std::process::exit(status);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("Linux is required");
    std::process::exit(1);
}
