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
cargo=cargo
if ! command -v cargo >/dev/null && [[ -x ${HOME:-}/.cargo/bin/cargo ]]; then
    cargo=$HOME/.cargo/bin/cargo
fi
binary=privatale
if [[ ${1:-} == --privatecon ]]; then binary=privatecon; fi
profile=debug
build_flags=()
if [[ ${1:-} == --link-modules || ${1:-} == --finance || ${1:-} == --finance-bench || ${1:-} == --contacts || ${1:-} == --contact-links || ${1:-} == --privatecon || ${1:-} == --integration || ${1:-} == --schedule || ${1:-} == --throttle || ${1:-} == --doctor || ${1:-} == --memlock || ${1:-} == --search ]]; then
    profile=release
    build_flags+=(--release)
fi
if ! { "$cargo" build "${build_flags[@]}" --locked --target-dir "$repo/target" -p privatale-cli --bin "$binary" &&
       "$cargo" build "${build_flags[@]}" --locked --target-dir "$repo/target" -p privatale-sync --example b32-memory-server; } >/dev/null 2>&1; then
    echo 'FAIL: could not build the host CLI and MemoryServer example' >&2
    exit 1
fi
exec python3 -I scripts/check-b32-host.py "$repo/target/$profile/$binary" \
    "$repo/target/$profile/examples/b32-memory-server" "$@"
