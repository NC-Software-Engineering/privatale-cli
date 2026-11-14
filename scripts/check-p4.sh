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
echo 'PASS P4 public sync-v1 contract against the reference server; private server/CLI transport checked separately'
