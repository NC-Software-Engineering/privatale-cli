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

# Linux host test: Bash, Rust/Cargo, OpenSSL and Python 3 (with SQLite).
#
# One mode per run. No argument runs the base two-agent scenario; `--<mode>`
# runs that scenario (the modes are listed at the top of `scenario` in
# scripts/check-b32-host.py).
#
# `--backup` also needs the Python package `cryptography` and the system
# library libsodium: the independent archive reader in
# tests/oracles/check_backup_vectors.py uses both. The pinned versions are in
# tests/oracles/requirements.txt and .github/workflows/full.yml.
#
# `--mcp` inspects /proc descriptors and a foreign UID only as root or with
# PRIVATALE_TEST_MCP_PROC=1 (which uses `sudo -n`). Otherwise that part is
# printed as UNVERIFIED and the run does not end with a plain PASS line.
#
# Historical mode: the path of an older `privatale` binary that predates
# module streams, given as the only argument, runs that binary as the second
# profile against the current client. No script builds such a binary, so no
# other check runs this mode.
set +x
set -eu

# ulimit reports KiB. Never lower the hard limit or try to bypass it.
soft=$(ulimit -Sl)
hard=$(ulimit -Hl)
if [[ $hard != unlimited ]] && (( hard < 65536 )); then
    printf 'FAIL: memlock requires 65536 KiB (soft=%s hard=%s)\n' "$soft" "$hard" >&2
    exit 1
fi
if [[ $soft != unlimited ]] && (( soft < 65536 )); then
    ulimit -Sl 65536 2>/dev/null || { echo 'FAIL: cannot raise soft memlock to 65536 KiB' >&2; exit 1; }
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"
if [[ ${1:-} == --backup ]] && ! python3 -I -c 'import ctypes.util, sys, cryptography; sys.exit(0 if ctypes.util.find_library("sodium") else 1)' 2>/dev/null; then
    echo 'FAIL: --backup needs the Python package "cryptography" and the system library libsodium (see tests/oracles/requirements.txt)' >&2
    exit 1
fi
cargo=cargo
if ! command -v cargo >/dev/null && [[ -x ${HOME:-}/.cargo/bin/cargo ]]; then
    cargo=$HOME/.cargo/bin/cargo
fi
binary=privatale
if [[ ${1:-} == --privatecon ]]; then binary=privatecon; fi
target=${CARGO_TARGET_DIR:-"$repo/target"}
profile=debug
build_flags=()
if [[ ${1:-} == --mcp || ${1:-} == --sensitive-fields || ${1:-} == --self-revoke || ${1:-} == --markdown-links || ${1:-} == --tree || ${1:-} == --tags || ${1:-} == --calendar || ${1:-} == --format-gate || ${1:-} == --backup || ${1:-} == --link-modules || ${1:-} == --finance || ${1:-} == --finance-bench || ${1:-} == --contacts || ${1:-} == --contact-links || ${1:-} == --privatecon || ${1:-} == --integration || ${1:-} == --schedule || ${1:-} == --throttle || ${1:-} == --doctor || ${1:-} == --memlock || ${1:-} == --search ]]; then
    profile=release
    build_flags+=(--release)
fi
examples=(--example b32-memory-server)
if [[ ${1:-} == --sensitive-fields || ${1:-} == --self-revoke || ${1:-} == --format-gate || ${1:-} == --link-modules ]]; then examples+=(--example b32-format-record); fi
if ! { "$cargo" build "${build_flags[@]}" --locked --target-dir "$target" -p privatale-cli --bin "$binary" &&
       "$cargo" build "${build_flags[@]}" --locked --target-dir "$target" -p privatale-sync "${examples[@]}"; } >/dev/null 2>&1; then
    echo 'FAIL: could not build the host CLI and MemoryServer example' >&2
    exit 1
fi
if [[ ${1:-} == --backup ]]; then
    "$cargo" build "${build_flags[@]}" --locked --offline --target-dir "$target" -p privatale-cli --example b32-legacy-pair
fi
target=$(cd -- "$target" && pwd)
if [[ ${1:-} == --format-gate && -z ${PRIVATALE_TEST_FORMAT_ZERO_CLI:-} ]]; then
    # Compile a synthetic old-capability reader from this exact source tree.
    # Its binary and Cargo fingerprints are isolated from the real client.
    fixture=$(mktemp -d "$target/format-zero.XXXXXX")
    trap 'rm -rf -- "$fixture"' EXIT
    mkdir "$fixture/source"
    cp -R Cargo.toml Cargo.lock rust-toolchain.toml .cargo crates "$fixture/source/"
    ln -s "$repo/vendor" "$fixture/source/vendor"
    source_file="$fixture/source/crates/privatale-core/src/format_v1.rs"
    sed -i 's/^pub const SUPPORTED: u32 = CONTACT_LINKS;$/pub const SUPPORTED: u32 = 0;/' "$source_file"
    grep -qx 'pub const SUPPORTED: u32 = 0;' "$source_file"
    "$cargo" build --manifest-path "$fixture/source/Cargo.toml" --locked --offline --release \
        --target-dir "$fixture/build" -p privatale-cli --bin privatale
    export PRIVATALE_TEST_FORMAT_ZERO_CLI="$fixture/build/release/privatale"
fi
if [[ ${1:-} == --sensitive-fields ]]; then
    # Exercise the actual CLI and agent with synthetic field descriptors and a
    # joined account file lacking the optional recovery recipient.
    fixture=$(mktemp -d "$target/field-policy.XXXXXX")
    trap 'rm -rf -- "$fixture"' EXIT
    mkdir "$fixture/source"
    cp -R Cargo.toml Cargo.lock rust-toolchain.toml .cargo crates "$fixture/source/"
    ln -s "$repo/vendor" "$fixture/source/vendor"
    python3 - "$fixture/source" <<'PYTHON'
from pathlib import Path
import sys
root = Path(sys.argv[1]) / "crates"
def replace(path, old, new):
    source = path.read_text()
    if source.count(old) != 1:
        raise SystemExit("fixture no longer matches the production source")
    path.write_text(source.replace(old, new))
for field in ("contact_name", "account_name"):
    replace(root / "privatale-core/src/stream_v1.rs", f"{field}: public,",
            f"{field}: FieldDescriptor {{ sensitive: true }},")
replace(root / "privatale-cli/src/account.rs",
        "recovery_public: Some(recovery_public(&secret, owner, envelope_id)?),",
        "recovery_public: None,")
PYTHON
    "$cargo" build --manifest-path "$fixture/source/Cargo.toml" --locked --offline --release \
        --target-dir "$fixture/build" -p privatale-cli --bin privatale
    for mode in --sensitive-fields --legacy-recovery; do
        python3 -I scripts/check-b32-host.py "$fixture/build/release/privatale" \
            "$target/$profile/examples/b32-memory-server" "$mode"
    done
    exit 0
fi
python3 -I scripts/check-b32-host.py "$target/$profile/$binary" \
    "$target/$profile/examples/b32-memory-server" "$@"
if [[ ${1:-} == --tree ]]; then
    python3 -I scripts/check-b32-host.py "$target/$profile/$binary" "$target/$profile/examples/b32-memory-server" --tree-link
fi
