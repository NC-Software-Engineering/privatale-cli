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
//! Owner-only Linux files and directories for the profile.
use crate::{Result, Safe};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
/// One IPC frame: room for a full document (1.5 MiB of text) even when JSON
/// escapes every character (`\u00XX`, 6 bytes), plus the envelope.
pub const MAX_FRAME: usize = 10 * 1024 * 1024;
pub fn uid() -> u32 {
    unsafe { libc::getuid() }
}
pub fn directory(path: &Path) -> Result<PathBuf> {
    checked_directory(path, DirectoryMode::Create)
}
/// Inspect an existing private directory without creating any component.
pub fn existing_directory(path: &Path) -> Result<PathBuf> {
    checked_directory(path, DirectoryMode::Existing)
}
/// Check a proposed private directory without creating its missing components.
pub fn prospective_directory(path: &Path) -> Result<PathBuf> {
    checked_directory(path, DirectoryMode::Prospective)
}
#[derive(PartialEq)]
enum DirectoryMode {
    Existing,
    Create,
    Prospective,
}

fn checked_directory(path: &Path, mode: DirectoryMode) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err("E_PATH");
    }
    let mut current = PathBuf::new();
    let mut missing = false;
    for c in path.components() {
        if !matches!(
            c,
            std::path::Component::RootDir | std::path::Component::Normal(_)
        ) {
            return Err("E_PATH");
        }
        current.push(c);
        if missing {
            continue;
        }
        let m = match fs::symlink_metadata(&current) {
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && mode == DirectoryMode::Prospective =>
            {
                missing = true;
                continue;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && mode == DirectoryMode::Create => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&current)
                    .safe("E_PATH")?;
                fs::symlink_metadata(&current).safe("E_PATH")?
            }
            Err(_) => return Err("E_PATH"),
            Ok(m) => m,
        };
        if !m.is_dir()
            || (m.uid() != uid() && m.uid() != 0)
            || (m.mode() & 0o022 != 0 && !(m.uid() == 0 && m.mode() & 0o1000 != 0))
        {
            return Err("E_PATH");
        }
    }
    if missing {
        return Ok(current);
    }
    let m = fs::symlink_metadata(path).safe("E_PATH")?;
    if m.uid() != uid() || m.mode() & 0o777 != 0o700 {
        return Err("E_PERMISSIONS");
    }
    fs::canonicalize(path).safe("E_PATH")
}
use std::os::unix::fs::DirBuilderExt;
pub fn open(path: &Path) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .safe("E_FILE")?;
    validate(&f)?;
    Ok(f)
}
pub fn inspect_file(path: &Path) -> Result<()> {
    validate_metadata(fs::symlink_metadata(path).safe("E_FILE")?)
}
pub fn validate(f: &File) -> Result<()> {
    validate_metadata(f.metadata().safe("E_FILE")?)
}
fn validate_metadata(m: fs::Metadata) -> Result<()> {
    if !m.is_file() || m.uid() != uid() || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
        return Err("E_PERMISSIONS");
    }
    Ok(())
}
pub fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut f = open(path)?;
    if f.metadata().safe("E_FILE")?.len() > MAX_FRAME as u64 {
        return Err("E_LIMIT");
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::by_ref(&mut f)
        .take((MAX_FRAME + 1) as u64)
        .read_to_end(&mut bytes)
        .safe("E_FILE")?;
    if bytes.len() > MAX_FRAME {
        return Err("E_LIMIT");
    }
    Ok(bytes)
}
pub fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .safe("E_EXISTS")?;
    f.write_all(bytes).safe("E_FILE")?;
    f.sync_all().safe("E_FILE")?;
    File::open(path.parent().ok_or("E_PATH")?)
        .safe("E_FILE")?
        .sync_all()
        .safe("E_FILE")
}
pub fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        open(path)?;
    }
    let tmp = path.with_extension(format!("{}.new", crate::hex(&crate::random::<16>()?)));
    create(&tmp, bytes)?;
    fs::rename(&tmp, path).safe("E_FILE")?;
    File::open(path.parent().ok_or("E_PATH")?)
        .safe("E_FILE")?
        .sync_all()
        .safe("E_FILE")
}
