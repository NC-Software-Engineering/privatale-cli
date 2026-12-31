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

# Pin the published CLI, which must match the workspace's WASM schema. Patch
# its build-tool lock only: `url` for RUSTSEC-2026-0592 and `tiny_http` for
# RUSTSEC-2026-0729 and RUSTSEC-2026-0730, which do not affect the workspace
# lock, and `serde_json` for RUSTSEC-2026-0649 and RUSTSEC-2026-0650, to the
# version the workspace lock uses.
version=0.2.130
archive_sha=c37f6904387d19a319525c74af274c73912f3871c35555aa49f3ea64ebb2fc7a
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --fail --silent --show-error --location --retry 3 \
  "https://static.crates.io/crates/wasm-bindgen-cli/wasm-bindgen-cli-$version.crate" \
  --output "$work/source.crate"
printf '%s  %s\n' "$archive_sha" "$work/source.crate" | sha256sum --check --status
mkdir "$work/source"
tar -xzf "$work/source.crate" --strip-components=1 -C "$work/source"
patch --batch --forward --fuzz=0 -d "$work/source" -p1 \
  < "$root/scripts/wasm-bindgen-cli-$version-lock.patch"
"$root/.tools/bin/cargo-audit" audit --file "$work/source/Cargo.lock"
cargo install --locked --force --path "$work/source" --root "$root/.tools"
