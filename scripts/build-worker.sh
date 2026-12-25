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
python3 -B scripts/web-types.py
tool=.tools/bin/wasm-bindgen
test "$("$tool" --version)" = 'wasm-bindgen 0.2.130'
target=${CARGO_TARGET_DIR:-target}
out="$target/worker"
mkdir -p "$target"
cargo tree --locked --offline --target wasm32-unknown-unknown -p privatale-wasm -e normal --prefix none > "$target/worker-dependencies.txt"
if grep -Eq '^(ureq|tokio|reqwest|rusqlite|libsqlite3-sys|openssl-sys|oo7) ' "$target/worker-dependencies.txt"; then
  echo 'Native dependency in Worker graph' >&2
  exit 1
fi
cargo clippy --locked --offline --target wasm32-unknown-unknown -p privatale-wasm -- -D warnings
# Rust panic locations can retain absolute registry and workspace paths.
# Scope remapping to this target so native getrandom flags remain intact.
paths=$(python3 - <<'PYFLAGS'
from pathlib import Path
import json, os
cargo = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")).resolve()
print("target.wasm32-unknown-unknown.rustflags=" + json.dumps([
    f"--remap-path-prefix={cargo}=/cargo",
    f"--remap-path-prefix={Path.cwd()}=/src",
]))
PYFLAGS
)
cargo build --config "$paths" --offline --locked --target wasm32-unknown-unknown --release -p privatale-wasm
"$tool" --target web --out-dir "$out" "$target/wasm32-unknown-unknown/release/privatale_wasm.wasm"
python3 - "$out/privatale_wasm_bg.wasm" <<'PYCHECK'
from pathlib import Path
import os, sys
wasm = Path(sys.argv[1]).read_bytes()
if any(os.fsencode(p) in wasm for p in (Path.cwd(), Path.home(), '/home/', '/Users/') if len(str(p)) > 1):
    raise SystemExit("Local build path in Worker binary")
PYCHECK
cp platforms/web/*.mjs platforms/web/client.d.mts "$out/"
mkdir -p "$out/sqlite"
cp platforms/web/vendor/sqlite-wasm/* "$out/sqlite/"
mkdir -p "$out/LICENSES"
cp LICENSE THIRD_PARTY_NOTICES.md "$out/"
cp LICENSES/*.txt "$out/LICENSES/"
cp platforms/web/vendor/provenance.json "$out/sqlite/"
wc -c "$out/privatale_wasm_bg.wasm" | tee "$out/size.txt"
(cd "$out" && sha256sum privatale_wasm_bg.wasm | tee wasm.sha256)
if [ "${1:-}" = --test ]; then
  cargo build --offline --locked --release -p privatale-sync --example b32-memory-server
  node tests/web/worker-lifecycle.mjs
  node tests/web/sqlite-adapter.mjs
  node tests/web/binding.mjs "$out" "$target/release/examples/b32-memory-server" --no-jspi
  node tests/web/binding.mjs "$out" "$target/release/examples/b32-memory-server" --public-fields
  node tests/web/binding.mjs "$out" "$target/release/examples/b32-memory-server"
  cargo build --offline --locked --target wasm32-unknown-unknown --release -p privatale-core --example web-archives --features documents
  "$tool" --target web --out-dir "$target/measure" "$target/wasm32-unknown-unknown/release/examples/web_archives.wasm"
  for op in backup export-json; do node tests/web/archives.mjs "$target/measure" "$op"; done
fi
