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
# Tests the implemented P2 increments, NOT full P2/CONF acceptance.
set -eu
cd "$(dirname "$0")/.."
python3 tests/oracles/export_json_v1_oracle.py
cargo test --locked --offline -p privatale-core --features native-store --test storage_v1
bash scripts/check-p2-dependencies.sh
cargo test --locked --offline --workspace --all-features
node scripts/check-p2-runtime.mjs
sh scripts/check-web-journal.sh
bash scripts/build-worker.sh --test
bash scripts/check-web-fields.sh
