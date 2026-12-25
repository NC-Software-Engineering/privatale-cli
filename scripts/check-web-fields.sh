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
repo=$PWD
target=${CARGO_TARGET_DIR:-target}
mkdir -p "$target"
target=$(cd "$target" && pwd)
fixture=$(mktemp -d "$target/web-fields.XXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
cp -R Cargo.toml Cargo.lock rust-toolchain.toml .cargo crates "$fixture/"
ln -s "$repo/vendor" "$fixture/vendor"
python3 - "$fixture/crates/privatale-core/src/stream_v1.rs" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
for field in ("contact_name", "account_name", "amount", "email", "phone"):
    old = f"{field}: public,"
    if s.count(old) != 1:
        raise SystemExit("field descriptor changed")
    s = s.replace(old, f"{field}: FieldDescriptor {{ sensitive: true }},")
p.write_text(s)
PY
# Keep the synthetic binary separate from distributable Worker artifacts.
cargo build --manifest-path "$fixture/Cargo.toml" --locked --offline --release \
    --target-dir "$target/web-fields-build" --target wasm32-unknown-unknown -p privatale-wasm
.tools/bin/wasm-bindgen --target web --out-dir "$fixture/worker" \
    "$target/web-fields-build/wasm32-unknown-unknown/release/privatale_wasm.wasm"
cp platforms/web/*.mjs platforms/web/client.d.mts "$fixture/worker/"
node tests/web/binding.mjs "$fixture/worker" "$target/release/examples/b32-memory-server" --fields
