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
// Worker of the browser storage probe: SQLite on the origin private file
// system and the core, which seals every record before it reaches SQLite.
// SYNTHETIC data only.
const notes = [];
// SQLite messages are returned as data instead of going to the console.
globalThis.sqlite3ApiConfig = {
  debug: () => undefined,
  log: () => undefined,
  warn: (...parts) => notes.push(parts.map(String).join(' ').slice(0, 200)),
  error: (...parts) => notes.push(parts.map(String).join(' ').slice(0, 200)),
};

const LOCK = 'privatale-store-probe';
const FILE = '/store.sqlite3';
let sqlite3 = null;
let pool = null;
let db = null;
let port = null;
let probe = null;
let release = null;

// One tab owns the store. The lock is held until the worker ends or closes it.
function acquire(wait) {
  return new Promise((resolve, reject) => {
    navigator.locks.request(LOCK, wait ? {} : { ifAvailable: true }, lock => {
      if (!lock) {
        resolve(false);
        return undefined;
      }
      resolve(true);
      return new Promise(done => { release = done; });
    }).catch(reject);
  });
}

async function open({ wait = false, withoutLock = false, cacheKiB = 0 }) {
  if (db) return { state: 'ready' };
  const started = performance.now();
  if (!withoutLock && !release && !(await acquire(wait))) return { state: 'other-tab' };
  const locked = performance.now();
  sqlite3 ??= await (await import('./sqlite/index.mjs')).default();
  const loaded = performance.now();
  // Without preserveOnInitFailure a failed start DELETES the files of the
  // store. A start fails, for one, when another tab holds the files.
  pool = await sqlite3.installOpfsSAHPoolVfs({
    name: 'privatale-probe', directory: '/privatale-probe', initialCapacity: 6,
    preserveOnInitFailure: true, forceReinitIfPreviouslyFailed: true,
  });
  if (pool.isPaused()) await pool.unpauseVfs();
  const installed = performance.now();
  const names = pool.getFileNames();
  db = new pool.OpfsSAHPoolDb(FILE);
  if (cacheKiB) db.exec(`pragma cache_size = -${Number(cacheKiB)}`);
  const integrity = db.selectValue('pragma integrity_check');
  const opened = performance.now();
  port ??= await import('./store-port.mjs');
  probe ??= await (await import('./web_store_probe.js')).default();
  port.attach(db, probe.memory);
  return {
    state: 'ready',
    integrity,
    journalLeft: names.some(name => name.endsWith('-journal')),
    files: names.length,
    sqlite: sqlite3.version.libVersion,
    journalMode: db.selectValue('pragma journal_mode'),
    synchronous: Number(db.selectValue('pragma synchronous')),
    pageSize: Number(db.selectValue('pragma page_size')),
    cachePages: Number(db.selectValue('pragma cache_size')),
    ms: {
      lock: locked - started, sqlite: loaded - locked, files: installed - loaded,
      database: opened - installed, core: performance.now() - opened,
    },
  };
}

function run(input) {
  const bytes = new TextEncoder().encode(JSON.stringify(input));
  const pointer = probe.probe_alloc(bytes.length);
  try {
    new Uint8Array(probe.memory.buffer, pointer, bytes.length).set(bytes);
    const length = probe.probe_run(pointer, bytes.length);
    const output = new Uint8Array(probe.memory.buffer, probe.probe_output(), length);
    return JSON.parse(new TextDecoder().decode(output));
  } finally {
    probe.probe_free(pointer, bytes.length);
  }
}

async function handle({ op, input = {} }) {
  switch (op) {
    case 'open':
      return open(input);
    case 'run': {
      const started = performance.now();
      const report = run(input);
      return { ...report, wallMs: performance.now() - started, portFailures: port.failures.slice() };
    }
    case 'memory':
      return {
        core: probe.memory.buffer.byteLength,
        sqlite: sqlite3.wasm.heap8u().buffer.byteLength,
        script: performance.memory?.usedJSHeapSize ?? null,
      };
    case 'storage': {
      const estimate = await navigator.storage.estimate();
      const rows = [];
      for (let table = 0; table < 7; table += 1) rows.push(Number(db.selectValue(`select count(*) from records${table}`)));
      return {
        usage: estimate.usage, persisted: await navigator.storage.persisted(), rows,
        databaseBytes: Number(db.selectValue('pragma page_count')) * Number(db.selectValue('pragma page_size')),
      };
    }
    case 'control': {
      // A file written in the clear on purpose: the search of the copied
      // files must find it, or the search proves nothing.
      const root = await navigator.storage.getDirectory();
      const handle = await (await root.getFileHandle('probe-control.txt', { create: true })).createSyncAccessHandle();
      handle.write(new TextEncoder().encode(input.text));
      handle.flush();
      handle.close();
      return {};
    }
    case 'spill': {
      // Pages of an open transaction that SQLite has already written to the file.
      const { capi, wasm } = sqlite3;
      const stack = wasm.pstack.pointer;
      try {
        const current = wasm.pstack.alloc(4);
        const highest = wasm.pstack.alloc(4);
        capi.sqlite3_db_status(db.pointer, capi.SQLITE_DBSTATUS_CACHE_SPILL ?? 12, current, highest, 0);
        return { pages: wasm.peek(current, 'i32') };
      } finally {
        wasm.pstack.restore(stack);
      }
    }
    case 'close':
      port?.detach();
      db?.close();
      db = null;
      // Gives the files back, so that another tab can open them.
      pool?.pauseVfs();
      release?.();
      release = null;
      return {};
    default:
      throw new TypeError('Unknown step');
  }
}

globalThis.onmessage = async event => {
  const { id } = event.data;
  try {
    globalThis.postMessage({ id, ok: true, value: await handle(event.data), notes: notes.splice(0) });
  } catch (error) {
    // The name only: a message could quote synthetic content. Opening touches
    // no record, so its message is safe and says what the browser refused.
    const detail = event.data.op === 'open' && error instanceof Error ? error.message.slice(0, 200) : undefined;
    globalThis.postMessage({ id, ok: false, error: error instanceof Error ? error.name : 'Error', detail, notes: notes.splice(0) });
  }
};
