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
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {resolve} from "node:path";
const {default:init}=await import(resolve(process.argv[2],"web_archives.js"));
const wasm=await init({module_or_path:readFileSync(resolve(process.argv[2],"web_archives_bg.wasm"))});
const operation=process.argv[3];
const initial=wasm.memory.buffer.byteLength;
const bytes=wasm.measure(Number(operation==='backup'));
assert(bytes>10000*(operation==="backup"?128:1024));
// Wasm linear memory cannot shrink. Each invocation gets its own process.
console.log(JSON.stringify({operation,entries:10000,bodyBytes:1024,outputBytes:bytes,
  initial,peakWasmBytes:wasm.memory.buffer.byteLength,peakProcessKiB:process.resourceUsage().maxRSS}));
