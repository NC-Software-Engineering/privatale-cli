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
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {once} from 'node:events';
import {join} from 'node:path';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';

const wrap = db => ({
  exec(q) {
    if(typeof q === 'string') return db.exec(q);
    const s = db.prepare(q.sql);
    if(q.callback) for(const row of s.all(...q.bind)) q.callback(Object.values(row));
    else s.run(...q.bind);
  },
  selectValue(sql,bind=[]) {
    const row=db.prepare(sql).get(...bind);
    return row && Object.values(row)[0];
  }
});
export const sqliteAdapter=(storage,db,media=db)=>storage(wrap(db),media===db?undefined:wrap(media));

export async function checkInterrupt(db,out,password){
  const temp=mkdtempSync(join(tmpdir(),'worker-interrupt-'));
  try{
    db.prepare('VACUUM INTO ?').run(join(temp,'journal.db'));
    const expected=db.prepare("SELECT generation FROM control WHERE stream='journal'").get().generation;
    for(const phase of ['interrupt','recover']){
      const worker=new Worker(new URL(import.meta.url),{workerData:{phase,temp,out,password,expected}});
      try{
        const [message]=await once(worker,'message',{signal:AbortSignal.timeout(60000)});
        assert.equal(message,phase);
      } finally {await worker.terminate();}
    }
    console.log('PASS terminate Wasm worker during SQLite transaction and recover original generation');
  } finally {rmSync(temp,{recursive:true,force:true});}
}
if(!isMainThread && workerData?.phase){
  const {temp,out,phase}=workerData;
  const {storage}=await import(join(out,'storage.mjs'));
  const {connect}=await import(join(out,'core.mjs'));
  const db=new DatabaseSync(join(temp,'journal.db'));
  const disk=sqliteAdapter(storage,db);
  let stop=false;
  const core=await connect((op,...args)=>{
    const value=disk(op,...args);
    if(stop&&op==='put'){
      parentPort.postMessage(phase);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0);
    }
    return value;
  },async()=>{throw Error('offline');},readFileSync(join(out,'privatale_wasm_bg.wasm')));
  const generation=()=>db.prepare("SELECT generation FROM control WHERE stream='journal'").get().generation;
  assert.equal(generation(),workerData.expected);
  const unlock=await core.request({op:'unlock',password:workerData.password});
  assert.equal(unlock.ok,true,unlock.error?.code);
  const list=await core.request({op:'list'});
  assert.deepEqual(list.value,[]);
  if(phase==='interrupt'){
    stop=true;
    const result=await core.request({op:'add',date:'2026-03-20',body:'partial write'});
    assert.fail(result.error?.code||'write was not interrupted');
  }
  assert.equal(generation(),workerData.expected);
  db.close();
  parentPort.postMessage(phase);
}
