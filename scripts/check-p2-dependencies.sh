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
python3 scripts/vendor_integrity.py
python3 tests/security/check-vendor.py
python3 scripts/check-public-source.py
python3 scripts/check-secrets.py tree
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-features --all-targets -- -D warnings
cargo test --locked --offline -p privatale-core --all-features --test dependency_backports --test sqlcipher_dependency
cargo check --locked --offline -p privatale-core --features documents --target wasm32-unknown-unknown
# The browser storage probe is compiled for the browser only, so it is linted for that target.
cargo clippy --locked --offline -p privatale-core --features documents --example web-store-probe --target wasm32-unknown-unknown -- -D warnings
