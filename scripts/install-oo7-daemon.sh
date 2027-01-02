#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD

# Pin the isolated Secret Service test provider. Patch its tool lock only, to
# the versions the workspace lock uses: `serde_json` for RUSTSEC-2026-0649 and
# RUSTSEC-2026-0650, `zbus` for RUSTSEC-2026-0724, RUSTSEC-2026-0740 and
# RUSTSEC-2026-0752, and `zgvariant` for RUSTSEC-2026-0751. The audited lock is
# kept beside the tool, and scripts/check-p3.sh audits it again.
version=0.7.1
archive_sha=0ccb4ae95c8c1551f2aad809eead8669939e04ede362ad3632e02b1419e275fb
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --fail --silent --show-error --location --retry 3 \
  "https://static.crates.io/crates/oo7-daemon/oo7-daemon-$version.crate" \
  --output "$work/source.crate"
printf '%s  %s\n' "$archive_sha" "$work/source.crate" | sha256sum --check --status
mkdir "$work/source"
tar -xzf "$work/source.crate" --strip-components=1 -C "$work/source"
patch --batch --forward --fuzz=0 -d "$work/source" -p1 \
  < "$root/scripts/oo7-daemon-$version-lock.patch"
"$root/.tools/bin/cargo-audit" audit --file "$work/source/Cargo.lock"
cargo install --locked --force --path "$work/source" --root "$root/.tools" \
  --no-default-features --features native_crypto --bin oo7-daemon
install -m 0644 "$work/source/Cargo.lock" "$root/.tools/oo7-daemon-$version.Cargo.lock"
