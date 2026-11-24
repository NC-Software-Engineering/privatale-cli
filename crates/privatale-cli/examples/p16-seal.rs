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
// Local SyncChecks bridge: stdin contains the proof followed by its canonical public context.
use std::io::{Read, Write};
fn main() {
    if run().is_err() {
        std::process::exit(1)
    }
}
fn run() -> Result<(), ()> {
    let mut b = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(1024)
        .read_to_end(&mut b)
        .map_err(|_| ())?;
    let (p, c) = b.split_at_checked(32).ok_or(())?;
    let pk = c.get(88..120).ok_or(())?.try_into().map_err(|_| ())?;
    let f =
        privatale_core::amk_v1::p16_seal(pk, c, p.try_into().map_err(|_| ())?).map_err(|_| ())?;
    std::io::stdout().write_all(&f).map_err(|_| ())
}
