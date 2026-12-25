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
// Synthetic documents run in native Rust AND actual WASM/Node, with packet
// exchange in both directions. No filesystem journal, network or production ABI.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';
import { appendFileSync } from 'node:fs';
const root = fileURLToPath(new URL('../', import.meta.url));
const tool = join(root, '.tools/bin/wasm-bindgen');
const target = resolve(root, process.env.CARGO_TARGET_DIR || 'target');
function command(program,args,options={}) {
 const p=spawnSync(program,args,{cwd:root,timeout:300_000,maxBuffer:8*1024*1024,...options});
 if(p.error) throw p.error;
 assert.equal(p.status,0,`${program} failed: ${p.stderr?.toString()}`);
 return p.stdout;
}
assert.equal(command(tool,['--version']).toString().trim(),'wasm-bindgen 0.2.130','Install pinned wasm-bindgen-cli 0.2.130 first');
command('cargo',['build','--locked','--offline','--release','-p','privatale-core','--features','documents','--example','documents-native'],{stdio:'inherit'});
command('cargo',['build','--locked','--offline','--release','-p','privatale-core','--features','documents','--example','documents-wasm','--target','wasm32-unknown-unknown'],{stdio:'inherit'});
command(tool,[join(target, 'wasm32-unknown-unknown/release/examples/documents_wasm.wasm'),'--target','nodejs','--no-typescript','--out-dir',join(target, 'p2-runtime')]);
// Official glue supplies all JS/WebCrypto imports. Expose its actual instance
// only to this raw-pointer test ABI; no fake RNG/imports or public JS API.
appendFileSync(join(target,'p2-runtime/documents_wasm.js'),'\nmodule.exports.__test_wasm = wasm;\n');
const require=createRequire(import.meta.url);
const module=require(join(target,'p2-runtime/documents_wasm.js'));
const api=module.__test_wasm;
assert.ok(api?.doc_alloc && api.doc_run && api.memory,'Missing document test ABI');
const binary=join(target,'release/examples/documents-native');
function native(input){return command(binary,[],{input});}
function wasm(input){
 const ptr=api.doc_alloc(input.length);
 try {
  new Uint8Array(api.memory.buffer,ptr,input.length).set(input);
  const out=api.doc_run(ptr,input.length);const length=api.doc_len();
  assert.ok(length<=4_000_000);return Buffer.from(new Uint8Array(api.memory.buffer,out,length));
 } finally {api.doc_free(ptr,input.length);}
}
const printed = Array(16).fill('abcd').join('-');
for (const runtime of [native, wasm]) {
  const account = (op, text) => runtime(Buffer.concat([Buffer.from([op]), Buffer.from(text)])).toString();
  for (const weak of ['short', 'Password1234', 'я'.repeat(12), 'ab' + 'я'.repeat(512)]) {
    assert.equal(account(6, weak), 'E_WEAK_PASSWORD');
  }
  assert.equal(account(6, 'ab' + 'я'.repeat(511)), 'ok');
  assert.equal(account(7, 'ABCD'.repeat(16)), printed);
  assert.equal(account(7, printed.replaceAll('-', ' ')), printed);
  assert.equal(account(7, printed.slice(1)), 'E_RECOVERY_CODE');
}
console.log('PASS: native and WASM password policy and recovery code compatibility');

const entropy = globalThis.crypto.getRandomValues(new Uint8Array(32));
assert.equal(wasm(Buffer.from([8, ...entropy])).toString(), 'ok');
assert.equal(wasm(Buffer.from([8])).toString(), 'E_ENTROPY');
assert.equal(wasm(Buffer.from([8, ...entropy.slice(1)])).toString(), 'E_ENTROPY');
console.log('PASS: WASM profile recovery with Web Crypto and rejection of missing or short entropy');

const report=native(Buffer.from([0]));
const wasmReport=wasm(Buffer.from([0]));
assert.ok(wasmReport.equals(report),`Native/WASM semantic report mismatch (native=${report.length}, wasm=${wasmReport.length} bytes)`);
for(const [producer,consumer] of [[native,wasm],[wasm,native]]){
 const bundle=producer(Buffer.from([1]));
 const modified=consumer(Buffer.concat([Buffer.from([2]),bundle]));
 const inspect=Buffer.concat([Buffer.from([3]),modified]);
 assert.deepEqual(native(inspect),wasm(inspect),'Cross-runtime shallow snapshot/delta/Unicode import mismatch');
}
console.log(`PASS: document native/WASM Node parity, 48 deterministic 2/3-replica delivery/replay/epoch scenarios and bidirectional snapshot+delta+shallow packet exchange (${report.length} report bytes)`);

const backup = command('python3', ['tests/oracles/check_backup_frames.py', '--empty-archive']);
for (const runtime of [native, wasm]) {
 const check = archive => runtime(Buffer.concat([Buffer.from([4]), archive]));
 assert.deepEqual(check(backup), Buffer.alloc(16, 73));
 const corrupt = Buffer.from(backup);
 corrupt[corrupt.length-1] ^= 1;
 assert.equal(check(corrupt).length, 0);
 assert.equal(check(backup.subarray(0, backup.length-1)).length, 0);
}
console.log('PASS: native and WASM authenticate the independent PTB1 fixture and reject damaged archives');

const accountFormat = command('python3', ['tests/oracles/account_format_record.py']);
for (const runtime of [native, wasm]) {
 const check = record => runtime(Buffer.concat([Buffer.from([5]), record]));
 assert.deepEqual(check(accountFormat), Buffer.from([1, 2, 0, 0]));
 const corrupt = Buffer.from(accountFormat);
 corrupt[24] ^= 1;
 assert.equal(check(corrupt).length, 0);
}
console.log('PASS: native and WASM authenticate the independent account format record');
