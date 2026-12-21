// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
const require = createRequire(import.meta.url);
const out = resolve(process.argv[2]);
const wasm = require(out + '/web_journal.js').__test_wasm;
const port = require(out + '/web-port.cjs');
port.init(wasm);
wasm.storage_cases();
console.log('WebStore shared transitions passed');
wasm.session_cases();
console.log('Account, lock, offline unlock, takeover and text sync passed');
wasm.search_cost();
console.log('Index projection + insertion for 10000 entries (ms)', port.elapsed());
