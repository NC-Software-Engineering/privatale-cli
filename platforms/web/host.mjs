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
// Imported by the generated glue. Each Worker owns one instance.
const decoder = new TextDecoder('utf-8', { fatal: true });
const encoder = new TextEncoder();
let memory, storage, transport, response;
export function attach(exports, store, send) {
  memory = exports.memory;
  storage = store;
  transport = send;
}
function bytes(ptr, len) { return new Uint8Array(memory.buffer, ptr >>> 0, len); }
export function entropy(ptr, len) {
  try {
    const out = bytes(ptr, len);
    for (let i = 0; i < len; i += 65536) crypto.getRandomValues(out.subarray(i, i + 65536));
    return 0;
  } catch { return -1; }
}
export function clock_ms() { return Date.now(); }
function read(ptr, len) { return JSON.parse(decoder.decode(bytes(ptr, len))); }
function write(value) {
  response = encoder.encode(JSON.stringify(value));
  return response.byteLength;
}
export function io(ptr, len) {
  try { return write(storage(...read(ptr, len))); } catch { return -1; }
}
export const exchange = new WebAssembly.Suspending(async (ptr, len) => {
  try { return write(await transport(...read(ptr, len))); } catch { return -1; }
});
export function receive(ptr, len) {
  if (!response || len !== response.byteLength) return -1;
  bytes(ptr, len).set(response);
  response = null;
  return 0;
}
