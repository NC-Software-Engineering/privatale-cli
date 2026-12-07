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
// Page of the browser storage probe: it only passes steps to the worker.
const worker = new Worker('/storage-worker.mjs', { type: 'module' });
const waiting = new Map();
let next = 0;
worker.onmessage = event => {
  const { id, ...reply } = event.data;
  waiting.get(id)?.(reply);
  waiting.delete(id);
};
worker.onerror = () => {
  for (const resolve of waiting.values()) resolve({ ok: false, error: 'WorkerError', notes: [] });
  waiting.clear();
};
globalThis.storageProbe = (op, input) => new Promise(resolve => {
  next += 1;
  waiting.set(next, resolve);
  worker.postMessage({ id: next, op, input });
});
document.getElementById('result').textContent = 'READY';
