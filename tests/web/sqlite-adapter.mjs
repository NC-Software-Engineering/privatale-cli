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
// Run the distributed SQLite oo1 bindings in memory. OPFS is checked separately.
import init from '../../platforms/web/vendor/sqlite-wasm/index.mjs';
import {storage} from '../../platforms/web/storage.mjs';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
globalThis.location=new URL('https://reference.invalid/');
const quiet=()=>{};
globalThis.sqlite3ApiConfig={log:quiet,warn:quiet,error:quiet,debug:quiet};
globalThis.fetch=async path=>{
 const file=new URL(path);
 assert.equal(file.protocol,'file:');
 assert.equal(file.href,new URL('../../platforms/web/vendor/sqlite-wasm/sqlite3.wasm',import.meta.url).href);
 return new Response(readFileSync(file),{headers:{'Content-Type':'application/wasm'}});
};
const sqlite=await init({wasmBinary:readFileSync('platforms/web/vendor/sqlite-wasm/sqlite3.wasm')});
const db=new sqlite.oo1.DB(':memory:');
const media=new sqlite.oo1.DB(':memory:');
const first=storage(db);
first('cache',2,'1/0',Uint8Array.of(7,8));
first('cache',0,'2/0',Uint8Array.of(4,5));
media.exec("CREATE TABLE chunks(seq INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, body BLOB NOT NULL); CREATE TRIGGER reject BEFORE INSERT ON chunks BEGIN SELECT RAISE(ABORT,'quota'); END");
const degraded=storage(db,media);
assert.equal(db.selectValue('SELECT count(*) FROM chunks'),1);
assert.equal(db.selectValue('PRAGMA secure_delete'),1);
degraded('cache',7,'12.34/0',Uint8Array.of(12,13));
degraded('begin','journal','0');
degraded('put',new Uint8Array(16),Uint8Array.of(6));
degraded('finish','journal');
media.exec('DROP TRIGGER reject');
const next=storage(db,media);
assert.deepEqual(next('cache',3,'1/0'),Uint8Array.of(7,8));
assert.deepEqual(next('cache',1,'2/0'),Uint8Array.of(4,5));
assert.equal(next('begin','journal',null),'1');
assert.deepEqual(next('next'),[new Uint8Array(16),Uint8Array.of(6)]);
assert.equal(next('next'),null);
next('finish','journal');
next('cache',5,'0/0');
const reopened=storage(db,media);
reopened('cache',2,'3/0',Uint8Array.of(10));
assert(!reopened('cache',3,'3/0'));
assert.deepEqual(reopened('cache',8,'12.34/0'),Uint8Array.of(12,13));
reopened('cache',7,'98.76/0',Uint8Array.of(1));
reopened('prune-uploads',[[12,34]]);
assert.equal(db.selectValue('SELECT count(*) FROM outgoing'),1);
assert.deepEqual(reopened('cache',8,'12.34/0'),Uint8Array.of(12,13));
reopened('cache',9,'12.34/0');
assert.equal(db.selectValue('SELECT count(*) FROM outgoing'),0);
db.close();media.close();
console.log('PASS SQLite WASM oo1, rollback, migration, binary reads and persistent limit');
