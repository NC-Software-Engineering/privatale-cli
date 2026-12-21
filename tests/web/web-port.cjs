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
let wasm, start, elapsed = 0;
exports.init = api => { wasm = api; };
exports.entropy = (ptr, len) => {
  const b = new Uint8Array(wasm.memory.buffer, ptr, len);
  for (let i=0; i<len; i+=65536) crypto.getRandomValues(b.subarray(i, i+65536));
  return 0;
};
exports.report = (ptr, len) => console.error(new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, ptr, len)));
exports.timer = begin => {
  if (begin) start = performance.now();
  else elapsed += performance.now() - start;
};
exports.elapsed = () => elapsed;
