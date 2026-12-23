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
import {Worker,isMainThread,parentPort,workerData} from 'node:worker_threads';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {sqliteAdapter} from './interrupt.mjs';

if(!isMainThread){
  WebAssembly.Suspending=WebAssembly.promising=undefined;
  const {out}=workerData;
  const {connect}=await import(join(out,'core.mjs'));
  const {storage}=await import(join(out,'storage.mjs'));
  const {blockingPort}=await import(join(out,'bridge.mjs'));
  const core=await connect(sqliteAdapter(storage,new DatabaseSync(':memory:')),
    blockingPort(data=>parentPort.postMessage(data)),readFileSync(join(out,'privatale_wasm_bg.wasm')));
  parentPort.on('message',async input=>parentPort.postMessage({response:await core.request(input)}));
  parentPort.postMessage({version:core.coreApiVersion});
}

export async function checkBridge(out,send,password){
  const {connectBridge}=await import(join(out,'bridge.mjs'));
  const worker=new Worker(new URL(import.meta.url),{workerData:{out}});
  worker.on('message',data=>worker.onmessage({data}));
  worker.on('error',e=>worker.onerror(e));
  try{
    const core=await connectBridge(worker,send);
    const run=async(op,args={})=>{
      const response=await core.request({op,...args});
      assert(response.ok,op+' '+response.error?.code);
      return response.value;
    };
    const {code}=await run('create',{password});
    await run('confirm',{code});
    const id=await run('add',{date:'2026-03-20',body:'synthetic'});
    const file=new Blob(['file without JSPI']);
    const attachment=await run('attachment-add',{id,revision:'1',mime:'application/octet-stream',file});
    await run('sync');
    await run('lock');
    assert.equal((await core.request({op:'list'})).error.code,'E_LOCKED');
    await run('unlock',{password});
    const chunks=[];
    await run('attachment-get',{id,attachment,output:new WritableStream({write:b=>chunks.push(b)})});
    assert.equal(await new Blob(chunks).text(),await file.text());
    console.log('PASS Wasm without JSPI, sync, lock and file streams');
  } finally {await worker.terminate();}
}
