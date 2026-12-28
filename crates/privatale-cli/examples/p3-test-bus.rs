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
//! Test-only private Unix broker, resolved with the audited WORKSPACE lock.
//! Not the upstream CLI's older vulnerable bytes lock; no TCP or system bus.
#[cfg(target_os = "linux")]
fn main() {
    use std::{
        os::unix::fs::{MetadataExt, PermissionsExt},
        path::Path,
    };
    let runtime = zruntime::LocalRuntime::new().expect("runtime");
    let result: Result<(), ()> = runtime.block_on(async {
        let path = std::env::args().nth(1).ok_or(())?;
        let p = Path::new(&path);
        if !p.is_absolute() || path.contains([',', '\n', ';']) {
            return Err(());
        }
        let parent = std::fs::symlink_metadata(p.parent().ok_or(())?).map_err(|_| ())?;
        if !parent.is_dir()
            || parent.uid() != unsafe { libc::getuid() }
            || parent.mode() & 0o777 != 0o700
        {
            return Err(());
        }
        unsafe {
            libc::umask(0o077);
        }
        let mut bus = busd::bus::Bus::for_address(Some(&format!("unix:path={path}")))
            .await
            .map_err(|_| ())?;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).map_err(|_| ())?;
        println!("READY");
        bus.run().await.map_err(|_| ())
    });
    if result.is_err() {
        eprintln!("E_TEST_BUS");
        std::process::exit(1);
    }
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
