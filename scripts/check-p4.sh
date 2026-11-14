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
export PATH="$HOME/.cargo/bin:$PATH"
[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 1; }
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings
python3 scripts/check-public-source.py
# Public /sync/v1 contract: wire examples and every conformance scenario against
# the in-memory reference server. The private server runs the same scenarios.
cargo test --locked --offline -p privatale-cli --lib sync_v1
cargo test --locked --offline -p privatale-cli --test sync_v1_fixtures --test sync_v1_conformance
# Core lifecycle (pulled epoch/purge, compaction snapshot, checkpoint omission,
# AMK versions, blob-backed large items) and the CLI sync engine against the
# reference server: STO-05 (1000 edits), STO-06, CONF-06/08/09/13, KEY-07 and
# SYNC-08. Release mode: the 1000-edit run is minutes unoptimized.
cargo test --locked --offline -p privatale-core --all-features --lib native_store::sync
cargo test --release --locked --offline -p privatale-cli --lib -- sync_engine keyring
echo 'PASS P4 public sync-v1 contract, core lifecycle and CLI sync engine against the reference server; private server/CLI e2e checked separately'
