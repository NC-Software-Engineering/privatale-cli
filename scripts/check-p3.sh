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
[ -x .tools/bin/oo7-daemon ] && [ -f .tools/oo7-daemon-0.7.1.Cargo.lock ] \
  || { echo 'Install the pinned isolated oo7-daemon test provider with scripts/install-oo7-daemon.sh (CONTRIBUTING.md)' >&2; exit 1; }
cargo fmt --all -- --check
# The private broker uses the workspace lock (including patched bytes), NOT the
# upstream busd CLI lock. The standalone upstream CLI is deliberately not used.
cargo build --release --locked --offline -p privatale-cli --bin privatale --example p3-test-bus
python3 scripts/check-p3-runtime.py
# The shell examples of the public documents, run as they are written.
python3 scripts/check-doc-examples.py
cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings
cargo test --locked --offline -p privatale-cli -p privatale-sync --lib
cargo test --locked --offline -p privatale-core --features documents --test editor_p3
python3 scripts/check-p3-secret-service.py
# The exact lock the installer built the provider with.
.tools/bin/cargo-audit audit --file .tools/oo7-daemon-0.7.1.Cargo.lock
echo 'PASS local Linux CLI/agent P3; account/sync transport is checked by the P4 checks'
