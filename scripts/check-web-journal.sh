#!/bin/sh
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
set -eu
cd "$(dirname "$0")/.."
cargo build --offline --locked --release --example web-journal -p privatale-sync --features reference-server --target wasm32-unknown-unknown
target=${CARGO_TARGET_DIR:-target}
out="$target/web-journal"
mkdir -p "$out"
PATH="$PWD/.tools/bin:$PATH" wasm-bindgen "$target/wasm32-unknown-unknown/release/examples/web_journal.wasm" --target nodejs --no-typescript --out-dir "$out"
printf '\nmodule.exports.__test_wasm = wasm;\n' >> "$out/web_journal.js"
cp tests/web/web-port.cjs "$out/"
node tests/web/web-journal.mjs "$out"
