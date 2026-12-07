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
// Browser storage probe in a disposable real Chrome: sealed records through
// the storage port, a second tab, writes stopped half way and a search of the
// copied browser files for anything readable. SYNTHETIC data only.
//
//   node scripts/check-browser.mjs --storage             the checks, 1 000 entries
//   node scripts/check-browser.mjs --storage --measure   also times 1 000 and 10 000
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cp, lstat, mkdtemp, readdir, readFile, rm } from 'node:fs/promises';
import { cpus, release, tmpdir, totalmem } from 'node:os';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Chrome } from './chrome.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
const target = resolve(root, process.env.CARGO_TARGET_DIR || 'target');
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const CANARY_DAY = '2031-07-19';
// One transaction of the stopped-write rounds: larger than the page cache
// given to those rounds, so SQLite writes to the file before the commit.
const ROWS = 500;
const ROW_BYTES = 2000;
const CACHE_KIB = 256;

function command(program, args) {
  const done = spawnSync(program, args, { cwd: root, timeout: 600_000, maxBuffer: 8 * 1024 * 1024 });
  if (done.error) throw done.error;
  assert.equal(done.status, 0, `${program} failed`);
  return done.stdout.toString();
}

function build() {
  const tool = join(root, '.tools/bin/wasm-bindgen');
  assert.equal(command(tool, ['--version']).trim(), 'wasm-bindgen 0.2.130', 'Install pinned wasm-bindgen-cli 0.2.130 first');
  command('cargo', ['build', '--locked', '--offline', '--release', '-p', 'privatale-core', '--features', 'documents', '--example', 'web-store-probe', '--target', 'wasm32-unknown-unknown']);
  command(tool, [join(target, 'wasm32-unknown-unknown/release/examples/web_store_probe.wasm'), '--target', 'web', '--no-typescript', '--out-dir', join(target, 'web-store-probe')]);
}

async function serve() {
  const server = spawn(process.execPath, ['tests/web/browser-server.mjs'], { cwd: root, stdio: ['ignore', 'pipe', 'ignore'] });
  const url = await new Promise((resolve, reject) => {
    let output = '';
    server.once('error', reject);
    server.once('exit', () => reject(new Error('Harness exited')));
    server.stdout.on('data', chunk => {
      output += chunk;
      const match = output.match(/http:\/\/127\.0\.0\.1:\d+\//);
      if (match) resolve(match[0]);
    });
  });
  return { server, page: `${url}storage.html` };
}

/** One step in the worker; fails unless the worker completed it. */
async function step(chrome, page, op, input = {}) {
  const reply = await chrome.evaluate(page, `storageProbe(${JSON.stringify(op)}, ${JSON.stringify(input)})`);
  assert.equal(reply.ok, true, `${op}: ${reply.error} ${reply.detail ?? ''} ${(reply.notes ?? []).join(' | ')}`);
  return reply.value;
}

/** One step of the core; fails unless the core reported success. */
async function run(chrome, page, input) {
  const reply = await step(chrome, page, 'run', input);
  assert.equal(reply.ok, true, `${input.step}: ${reply.error}`);
  assert.deepEqual(reply.portFailures, [], `${input.step}: storage port failures`);
  return { ...reply.result, wallMs: reply.wallMs };
}

async function opened(chrome, page, input = {}) {
  const state = await step(chrome, page, 'open', input);
  assert.equal(state.state, 'ready');
  assert.equal(state.integrity, 'ok');
  return state;
}

function secrets() {
  // Random for each run and never part of a served file, so that the browser
  // can only have them from the steps themselves.
  return {
    canary: `canary${randomBytes(12).toString('hex')}`,
    control: `control${randomBytes(12).toString('hex')}`,
    password: `probe ${randomBytes(9).toString('hex')}`,
  };
}

const unlock = (password, more = {}) => ({ step: 'unlock', password, source: 'snapshots', rowsPerCall: 0, index: true, digest: true, ...more });

async function files(directory) {
  const found = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) found.push(...await files(path));
    else if (entry.isFile()) found.push(path);
  }
  return found;
}

/** Copies the browser files and searches the copy for each text. */
async function search(profile, texts) {
  const copy = await mkdtemp(join(tmpdir(), 'privatale-storage-copy-'));
  try {
    await cp(profile, copy, { recursive: true, filter: async source => { const s = await lstat(source); return s.isDirectory() || s.isFile(); } });
    const hits = Object.fromEntries(Object.keys(texts).map(name => [name, []]));
    let bytes = 0;
    const paths = await files(copy);
    for (const path of paths) {
      const data = await readFile(path);
      bytes += data.length;
      for (const [name, text] of Object.entries(texts)) {
        if (data.includes(Buffer.from(text, 'utf8')) || data.includes(Buffer.from(text, 'utf16le'))) hits[name].push(relative(copy, path));
      }
    }
    return { files: paths.length, bytes, hits };
  } finally {
    await rm(copy, { recursive: true, force: true });
  }
}

async function checks(address, entries) {
  const profile = await mkdtemp(join(tmpdir(), 'privatale-storage-'));
  const { canary, control, password } = secrets();
  let chrome;
  try {
    chrome = await Chrome.launch(profile);
    const first = await chrome.page(address);
    const start = await opened(chrome, first);
    assert.equal(start.journalLeft, false);
    const setup = await run(chrome, first, { step: 'setup', password });
    const seeded = await run(chrome, first, { step: 'seed', password, canary, start: 0, count: entries, batch: 500 });
    await step(chrome, first, 'control', { text: control });

    // What was written is what unlocking reads back, in every list.
    const numbers = [...Array(entries).keys()];
    const deleted = n => n % 33 === 5;
    const lists = await run(chrome, first, unlock(password));
    assert.equal(lists.digest, seeded.digest);
    assert.equal(lists.entries, entries);
    assert.equal(lists.trash, numbers.filter(deleted).length);
    assert.equal(lists.children, numbers.filter(n => n % 10 === 3 && !deleted(n) && !deleted(n - 1)).length);
    assert.equal(lists.firstTitleChars > 0, true);
    const single = await run(chrome, first, unlock(password, { rowsPerCall: 1 }));
    assert.equal(single.digest, seeded.digest);
    assert.equal(single.portCalls > entries, true);
    const wrong = await step(chrome, first, 'run', unlock(`${password}x`));
    assert.deepEqual([wrong.ok, wrong.error], [false, 'E_PASSWORD']);
    const stored = await step(chrome, first, 'storage');
    assert.deepEqual(stored.rows, [1, entries, seeded.changes, 0, 0, entries, entries]);
    // The sealed list rows give the same lists without importing a document.
    const fromRows = await run(chrome, first, unlock(password, { source: 'rows' }));
    assert.deepEqual([fromRows.listDigest, lists.listDigest], [seeded.listDigest, seeded.listDigest]);
    assert.deepEqual([fromRows.entries, fromRows.trash, fromRows.children, fromRows.days], [lists.entries, lists.trash, lists.children, lists.days]);
    const fromTexts = await run(chrome, first, unlock(password, { source: 'rows+texts' }));
    assert.deepEqual([fromTexts.digest, fromTexts.words], [seeded.digest, lists.words]);

    // A second tab is told that another tab owns the store, and cannot open
    // the files even if it ignores that.
    const second = await chrome.page(address);
    assert.equal((await step(chrome, second, 'open')).state, 'other-tab');
    const forced = await chrome.evaluate(second, `storageProbe('open', { withoutLock: true })`);
    assert.equal(forced.ok, false);
    await chrome.closePage(first);
    const takeover = performance.now();
    await opened(chrome, second, { wait: true });
    const takeoverMs = performance.now() - takeover;
    assert.equal((await run(chrome, second, unlock(password))).digest, seeded.digest);

    // With the small cache one transaction reaches the file before its commit.
    await step(chrome, second, 'close');
    const small = await opened(chrome, second, { wait: true, cacheKiB: CACHE_KIB });
    assert.equal(ROWS * ROW_BYTES > CACHE_KIB * 1024 * 2, true);
    const whole = await run(chrome, second, { step: 'append', password, canary, rows: ROWS, bytes: ROW_BYTES, generations: 1 });
    const spilled = (await step(chrome, second, 'spill')).pages;
    assert.equal(spilled > 0, true, 'The transaction must reach the file before the commit');

    // Stop the browser process while it writes; after a restart every
    // transaction is there as a whole or not at all.
    const rounds = [];
    let page = second;
    let generation = whole.generation;
    for (let round = 0; round < 14 && (round < 5 || rounds.filter(r => r.journalLeft).length < 2); round += 1) {
      const delay = Math.round(setup.sealMs * 1.2 + 60 + Math.random() * 500);
      const writing = chrome.evaluate(page, `storageProbe('run', ${JSON.stringify({ step: 'append', password, canary, rows: ROWS, bytes: ROW_BYTES, generations: 1_000_000 })})`);
      writing.catch(() => undefined);
      await sleep(delay);
      assert.equal(chrome.killRenderers() > 0, true);
      await Promise.race([writing.catch(() => undefined), sleep(3000)]);
      await chrome.closePage(page);
      page = await chrome.page(address);
      const reopened = await opened(chrome, page, { wait: true, cacheKiB: CACHE_KIB });
      const state = await run(chrome, page, { step: 'generations', password, rows: ROWS });
      assert.deepEqual([state.partial, state.beyond, state.missing, state.wrong], [0, 0, 0, 0]);
      assert.equal(state.rows, state.generation * ROWS);
      assert.equal(state.generation >= generation, true);
      rounds.push({ delayMs: delay, journalLeft: reopened.journalLeft, committed: state.generation - generation });
      generation = state.generation;
    }
    assert.equal(rounds.some(r => r.journalLeft), true, 'No round stopped inside a transaction');
    assert.equal(rounds.some(r => r.committed > 0), true, 'No round committed anything');
    // The journal entries written at the start are untouched by all of it.
    assert.equal((await run(chrome, page, unlock(password))).digest, seeded.digest);
    const usage = await step(chrome, page, 'storage');
    const version = chrome.version;
    await chrome.close();
    chrome = null;

    // Nothing readable in a copy of the browser files, except the control.
    const found = await search(profile, {
      canary, password, day: CANARY_DAY, control, database: 'SQLite format 3\0',
    });
    // Chrome keeps the origin private file system under this directory.
    const inStore = path => path.startsWith('Default/File System/');
    assert.equal(found.hits.control.some(inStore), true, 'The search must find the control file');
    assert.equal(found.hits.database.some(inStore), true, 'The search must cover the database');
    assert.deepEqual(found.hits.canary, []);
    assert.deepEqual(found.hits.password, []);
    // A date is short enough to appear in a browser file of its own by chance.
    assert.deepEqual(found.hits.day.filter(inStore), []);
    return {
      browser: version, entries, changes: seeded.changes, recordBytes: seeded.recordBytes,
      sqlite: start.sqlite, journalMode: start.journalMode, synchronous: start.synchronous,
      pageSize: start.pageSize, cachePages: start.cachePages, smallCachePages: small.cachePages,
      secondTab: { refused: 'other-tab', withoutLock: forced.error, takeoverMs: Math.round(takeoverMs) },
      stoppedWrites: { rowsPerTransaction: ROWS, pagesWrittenBeforeCommit: spilled, rounds },
      copy: { files: found.files, bytes: found.bytes, controlFiles: found.hits.control.length, storeFiles: found.hits.database.filter(inStore).length, usageBytes: usage.usage },
    };
  } finally {
    await chrome?.close();
    await rm(profile, { recursive: true, force: true });
  }
}

const median = values => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)];
const round1 = value => Math.round(value * 10) / 10;
const mib = bytes => round1(bytes / 1048576);
const SOURCES = ['snapshots', 'rows', 'rows+texts'];

async function measure(address, entries, runs) {
  const profile = await mkdtemp(join(tmpdir(), 'privatale-storage-'));
  const { canary, password } = secrets();
  let chrome;
  try {
    chrome = await Chrome.launch(profile);
    let page = await chrome.page(address);
    await opened(chrome, page);
    await run(chrome, page, { step: 'setup', password });
    const seeded = await run(chrome, page, { step: 'seed', password, canary, start: 0, count: entries, batch: 500 });
    const stored = await step(chrome, page, 'storage');
    await chrome.close();

    // Each run is a new browser process: nothing is left in memory from the
    // run before. The operating system file cache stays warm.
    async function sample(variant) {
      chrome = await Chrome.launch(profile);
      page = await chrome.page(address);
      const pids = chrome.renderers();
      const before = chrome.memory(pids);
      const start = await opened(chrome, page);
      let highest = 0;
      const watch = setInterval(() => { highest = Math.max(highest, chrome.memory(pids).own); }, 20);
      const lists = await run(chrome, page, unlock(password, { digest: false, ...variant }));
      clearInterval(watch);
      assert.equal(lists.entries, entries);
      const after = chrome.memory(pids);
      const memory = await step(chrome, page, 'memory');
      const reads = await run(chrome, page, { step: 'read', count: 200 });
      const held = await run(chrome, page, { step: 'held' });
      await chrome.close();
      chrome = null;
      return { start: start.ms, lists, reads, memory, held, before, after, highest: Math.max(highest, after.own) };
    }
    const samples = {};
    for (const source of SOURCES) {
      samples[source] = [];
      for (let n = 0; n < runs; n += 1) samples[source].push(await sample({ source }));
    }
    const single = await sample({ rowsPerCall: 1 });
    const plain = await sample({ index: false });

    chrome = await Chrome.launch(profile);
    page = await chrome.page(address);
    await opened(chrome, page);
    assert.equal((await run(chrome, page, unlock(password))).digest, seeded.digest);
    const parts = (await run(chrome, page, { step: 'profile', password })).ms;
    const derive = {};
    for (const t of [3, 4]) {
      const times = [];
      for (let n = 0; n < 3; n += 1) times.push((await run(chrome, page, { step: 'derive', password, t })).ms);
      derive[`t${t}`] = { ms: times.map(Math.round), medianMs: Math.round(median(times)) };
    }
    const version = chrome.version;
    await chrome.close();
    chrome = null;

    const summary = (list, pick, digits = Math.round) => ({ median: digits(median(list.map(pick))), max: digits(Math.max(...list.map(pick))) });
    // The part the threshold is about: read, open, import and build the lists.
    const work = s => s.lists.ms.read + s.lists.ms.open + s.lists.ms.import + s.lists.ms.lists;
    const sources = {};
    for (const source of SOURCES) {
      const list = samples[source];
      sources[source] = {
        readOpenImportListsMs: summary(list, work),
        readMs: summary(list, s => s.lists.ms.read), openMs: summary(list, s => s.lists.ms.open),
        importMs: summary(list, s => s.lists.ms.import), listsMs: summary(list, s => s.lists.ms.lists),
        wholeTreeMs: summary(list, s => s.lists.ms.tree), wordIndexMs: summary(list, s => s.lists.ms.index),
        passwordKeyMs: summary(list, s => s.lists.ms.key), totalMs: summary(list, s => s.lists.ms.total),
        recordMiB: mib(list[0].lists.recordBytes), portCalls: list[0].lists.portCalls,
        memoryMiB: {
          // What unlocking adds to the renderer process, at its highest and afterwards.
          addedHighest: summary(list, s => (s.highest - s.before.own) / 1048576),
          addedAfter: summary(list, s => (s.after.own - s.before.own) / 1048576),
          core: summary(list, s => s.memory.core / 1048576), sqlite: summary(list, s => s.memory.sqlite / 1048576),
          rendererOwnHighest: summary(list, s => s.highest / 1048576),
          rendererResidentPeak: summary(list, s => s.after.peak / 1048576),
        },
        held: list[0].held,
      };
    }
    const base = samples.snapshots;
    return {
      browser: version, entries, changes: seeded.changes, runs,
      seedMs: { total: Math.round(seeded.ms.total), create: Math.round(seeded.ms.create), seal: Math.round(seeded.ms.seal), write: Math.round(seeded.ms.write) },
      stored: {
        snapshotAndChangeMiB: mib(seeded.recordBytes), listRowMiB: mib(seeded.listRowBytes), textCopyMiB: mib(seeded.textCopyBytes),
        databaseMiB: mib(stored.databaseBytes), originUsageMiB: mib(stored.usage), persisted: stored.persisted,
      },
      startMs: {
        sqlite: summary(base, s => s.start.sqlite), files: summary(base, s => s.start.files),
        databaseWithIntegrityCheck: summary(base, s => s.start.database), core: summary(base, s => s.start.core),
      },
      rendererBeforeOpenMiB: { own: summary(base, s => s.before.own / 1048576), resident: summary(base, s => s.before.resident / 1048576) },
      sources,
      importPerEntryMs: {
        documentLibrary: round1(parts.library / entries * 1000) / 1000, wholeEntry: round1(parts.entry / entries * 1000) / 1000,
        listFields: round1(parts.fields / entries * 1000) / 1000,
      },
      rowAtATime: { readMs: Math.round(single.lists.ms.read), portCalls: single.lists.portCalls, bufferedReadMs: Math.round(median(base.map(s => s.lists.ms.read))), bufferedPortCalls: base[0].lists.portCalls },
      withoutWordIndex: { coreMiB: Math.round(plain.memory.core / 1048576), addedHighestMiB: Math.round((plain.highest - plain.before.own) / 1048576) },
      openOneEntryMs: { mean: round1(median(base.map(s => s.reads.ms / s.reads.count))), longest: round1(Math.max(...base.map(s => s.reads.longestMs))) },
      passwordKey: derive,
    };
  } finally {
    await chrome?.close();
    await rm(profile, { recursive: true, force: true });
  }
}

function machine() {
  const git = args => spawnSync('git', args, { cwd: root }).stdout.toString().trim();
  return {
    cpu: cpus()[0]?.model ?? 'unknown', threads: cpus().length, memoryGiB: Math.round(totalmem() / 2 ** 30),
    kernel: release(), node: process.version,
    revision: git(['rev-parse', '--short', 'HEAD']), uncommitted: git(['status', '--porcelain']) !== '',
  };
}

export async function runStorageCheck(args) {
  let server;
  try {
    build();
    const started = await serve();
    server = started.server;
    const report = { status: 'PASS', machine: machine(), checks: await checks(started.page, 1000) };
    if (args.includes('--measure')) {
      report.measured = [];
      for (const entries of [1000, 10000]) report.measured.push(await measure(started.page, entries, 5));
    }
    console.log(JSON.stringify(report));
    return 0;
  } catch (error) {
    // Assertion text names the failed check; it never holds stored content.
    console.error(`FAIL: browser storage probe: ${error instanceof Error ? error.message.split('\n')[0] : 'error'}`);
    return 1;
  } finally {
    server?.kill();
  }
}
