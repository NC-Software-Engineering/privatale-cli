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
// Storage port of the browser storage probe, over one SQLite database.
// Tables hold opaque records; nothing here can read them.
let db = null;
let memory = null;
let statements = [];
let open = false;
export const failures = [];

const TABLES = 7;
const view = (pointer, length) => new Uint8Array(memory.buffer, pointer, length);
function failed(error) {
  // Names only: a message could quote stored bytes.
  failures.push(error instanceof Error ? error.name : 'Error');
  return true;
}

export function attach(database, wasmMemory) {
  db = database;
  memory = wasmMemory;
  statements = [];
  for (let table = 0; table < TABLES; table += 1) {
    db.exec(`create table if not exists records${table} (k blob primary key, v blob not null) without rowid`);
    statements.push({
      put: db.prepare(`insert or replace into records${table} (k, v) values (?1, ?2)`),
      get: db.prepare(`select v from records${table} where k = ?1`),
      first: db.prepare(`select k, v from records${table} order by k limit ?1`),
      next: db.prepare(`select k, v from records${table} where k > ?1 order by k limit ?2`),
    });
  }
}

export function detach() {
  for (const set of statements) for (const statement of Object.values(set)) statement.finalize();
  statements = [];
  db = null;
  open = false;
}

export function port_entropy(out, length) {
  try {
    crypto.getRandomValues(view(out, length));
    return 0;
  } catch (error) {
    failed(error);
    return 1;
  }
}

export function port_now() {
  return performance.now();
}

export function port_begin() {
  try {
    if (open) return 1;
    db.exec('begin immediate');
    open = true;
    return 0;
  } catch (error) {
    failed(error);
    return 1;
  }
}

export function port_commit() {
  try {
    if (!open) return 1;
    open = false;
    db.exec('commit');
    return 0;
  } catch (error) {
    failed(error);
    try { db.exec('rollback'); } catch { /* The first failure is the one reported. */ }
    return 1;
  }
}

export function port_put(table, key, keyLength, value, length) {
  const statement = statements[table]?.put;
  try {
    // A write outside a transaction would not be atomic with its neighbours.
    if (!statement || !open || keyLength === 0) return 1;
    statement.bind(1, view(key, keyLength)).bind(2, view(value, length)).stepReset();
    return 0;
  } catch (error) {
    failed(error);
    statement?.reset();
    return 1;
  }
}

export function port_get(table, key, keyLength, out, capacity) {
  const statement = statements[table]?.get;
  try {
    if (!statement) return -2;
    statement.bind(1, view(key, keyLength));
    if (!statement.step()) return -1;
    const value = statement.get(0);
    if (value.length > capacity) return -2;
    view(out, value.length).set(value);
    return value.length;
  } catch (error) {
    failed(error);
    return -2;
  } finally {
    statement?.reset();
  }
}

export function port_scan(table, after, afterLength, rows, out, capacity) {
  const set = statements[table];
  const statement = afterLength === 0 ? set?.first : set?.next;
  try {
    if (!statement) return -2;
    const limit = rows === 0 ? -1 : rows;
    if (afterLength === 0) statement.bind(1, limit);
    else statement.bind(1, view(after, afterLength)).bind(2, limit);
    const target = view(out, capacity);
    const lengths = new DataView(memory.buffer, out, capacity);
    let written = 0;
    while (statement.step()) {
      const key = statement.get(0);
      const value = statement.get(1);
      const size = 8 + key.length + value.length;
      if (written + size > capacity) {
        // The caller asks again from the last row it received.
        if (written === 0) return -2;
        break;
      }
      lengths.setUint32(written, key.length, true);
      lengths.setUint32(written + 4, value.length, true);
      target.set(key, written + 8);
      target.set(value, written + 8 + key.length);
      written += size;
    }
    return written;
  } catch (error) {
    failed(error);
    return -2;
  } finally {
    statement?.reset();
  }
}
