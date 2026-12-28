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
// Exercise the real Worker and client message handlers with a synthetic
// storage port, core and HTTP endpoint. Never open a socket or user profile.
import assert from 'node:assert/strict';
import {mkdtemp,copyFile,writeFile,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {openJournal,storagePersistence,storageStatus} from '../../platforms/web/client.mjs';

const temp=await mkdtemp(join(tmpdir(),'worker-lifecycle-'));
try{
  for(const name of ['worker','host','preview','bridge'])
    await copyFile(new URL('../../platforms/web/'+name+'.mjs',import.meta.url),join(temp,name+'.mjs'));
  await writeFile(join(temp,'storage.mjs'),'export async function openStore(){}');
  await writeFile(join(temp,'core.mjs'),`
    import {beginFiles,endFiles,filePort} from './host.mjs';
    export async function connect(store,send){
      return {coreApiVersion:6,async request({op,output},signal){
        const plan=globalThis.syncPlan;
        if(output){
          await beginFiles({op,output},signal);
          try{
            try{await filePort(1,0,1,new Uint8Array(1));}
            finally{await endFiles(!signal.aborted);}
            return {ok:true,events:[]};
          }catch{return {ok:false,error:{code:'E_FILE'},events:[]};}
        }
        if(op==='lock')return {ok:true,value:true,events:[{type:'locked'}]};
        if(op==='status')return {ok:true,value:'locked',events:[]};
        if(op==='show'&&plan?.slow)await new Promise(resolve=>setTimeout(resolve,20));
        if(op==='show')return {ok:true,value:'shown',events:[]};
        try{
          if(plan&&op==='sync'){
            const events=[{type:'documentChanged',id:'same'},{type:'attempt',id:String(++plan.attempts)}];
            try{
              // Work which stays done, then the fixed cost of an attempt.
              while(plan.left){await send('POST',plan.path);plan.left--;}
              for(let i=0;i<plan.overhead;i++)await send('GET','/sync');
              return {ok:true,value:'synced',events};
            }catch(e){return {ok:false,error:{code:'E_SYNC_NETWORK'},events};}
          }
          const path=op==='foreign'?'//other.invalid/path':'/sync';
          let [code]=await send('GET',path);
          // Like the core: a 401 is repeated once.
          if(code===401)[code]=await send('GET',path);
          return {ok:true,value:code,events:[]};
        }catch(e){return {ok:false,error:{code:e.message},events:[]};}
      }};
    }`);
  globalThis.location=new URL('https://app.invalid');
  let launches=0,stops=0,renewals=0,calls=0;
  Object.defineProperty(globalThis,'navigator',{value:{
    locks:{request:(_name,_opts,run)=>run({})},
    storage:{getDirectory(){},persisted:async()=>false,persist:async()=>true}
  }});
  let portsOnly=false, onCall;
  globalThis.Worker=class {
    constructor(){
      globalThis.postMessage=data=>queueMicrotask(()=>this.onmessage({data}));
      const endpoint={};
      globalThis.self=endpoint;
      this.postMessage=data=>{
        if(portsOnly&&data.command?.output instanceof WritableStream)throw new DOMException('','DataCloneError');
        queueMicrotask(()=>{
        if(data.command?.op==='crash')this.onerror({preventDefault(){}});
        else endpoint.onmessage({data});
      });};
      import(join(temp,'worker.mjs')+'?instance='+(++launches)).catch(error=>{throw error;});
    }
    terminate(){stops++;}
  };
  globalThis.fetch=async(path,{headers,signal,redirect,mode,credentials,cache})=>{
    assert.deepEqual([redirect,mode,credentials,cache],['error','same-origin','omit','no-store']);
    calls++;
    if(globalThis.syncPlan){onCall?.();return new Response(null,{status:200});}
    assert.equal(path,'/sync');
    if(headers.Authorization==='Bearer slow'){
      return new Promise((_,reject)=>signal.addEventListener('abort',()=>reject(Error('aborted'))));
    }
    return new Response(null,{status:headers.Authorization==='Bearer fresh'?200:401});
  };
  assert.equal(await storagePersistence(),'best-effort');
  assert.equal(await storagePersistence(true),'persistent');
  const empty={request:async()=>({ok:true,value:'uninitialized'})};
  assert.deepEqual((await storageStatus(empty)).warnings,['eviction-risk']);
  assert.deepEqual(await storageStatus(empty,{previouslyEnrolled:true,request:true}),
    {persistence:'persistent',unsent:null,warnings:['possible-data-loss']});
  const pending={request:async({op})=>({ok:true,value:op==='status'?'unlocked':{unsent:'2'}})};
  assert.deepEqual((await storageStatus(pending)).warnings,['eviction-risk','unsent-changes']);
  const newer={request:async({op})=>op==='status'?{ok:true,value:'unlocked'}:{ok:false,error:{code:'E_FORMAT_OUTDATED'}}};
  assert.equal((await storageStatus(newer)).unsent,null);
  const app=await openJournal({renew:async()=>++renewals===1?'fresh':'expired'});
  assert.equal((await app.request({op:'foreign'},'expired')).error.code,'E_SYNC_AUTH');
  assert.equal(calls,0);
  assert.equal((await app.request({op:'sync'},'expired')).value,200);
  assert.equal((await app.request({op:'sync'},'expired')).value,401);
  assert.equal(renewals,2);
  assert.equal(calls,4);
  const uploading=app.request({op:'attachment-add'},'slow');
  await new Promise(resolve=>setImmediate(resolve));
  const queued=app.request({op:'sync'},'slow');
  const locking=app.request({op:'lock'});
  const next=app.request({op:'status'});
  assert.equal((await uploading).ok,false);
  assert.equal((await queued).error.code,'E_LOCKED');
  assert((await locking).ok);
  assert.equal((await next).value,'locked');
  assert.equal(stops,1);
  assert.equal(launches,2);
  const sync=app.request({op:'sync'},'slow');
  await new Promise(resolve=>setImmediate(resolve));
  assert((await app.request({op:'lock'})).ok);
  assert.equal((await sync).ok,false);
  assert.equal(stops,2);
  for(portsOnly of [false,true]){
    const received=[];
    const sink=new WritableStream({write:chunk=>received.push(...chunk),close:()=>received.push('closed')});
    assert((await app.request({op:'backup',output:sink})).ok);
    assert.deepEqual(received,[0,'closed']);
    const broken=new WritableStream({write(){throw Error('disk full');}});
    assert.equal((await app.request({op:'backup',output:broken})).error.code,'E_FILE');
    for(const method of ['write','close']){
      const {promise,resolve}=Promise.withResolvers();
      const output=new WritableStream({[method](){resolve();return new Promise(()=>{});}});
      const exporting=app.request({op:'backup',output});
      await promise;
      assert((await app.request({op:'lock'})).ok);
      assert.equal((await exporting).error.code,'E_FILE');
    }
  }
  assert.equal((await app.request({op:'crash'})).error.code,'E_WORKER');
  assert.equal((await app.request({op:'status'})).error.code,'E_WORKER');
  app.close();
  assert.equal((await app.request({op:'status'})).error.code,'E_WORKER');
  // Waiting commands do not wait for a whole sync, and constant use does not
  // keep a sync from finishing, whether or not its work can be resumed.
  for(const [path,left,writes] of [['/sync/v1/push',300],['/sync/v1/push',1,true],['/blobs/v1/x/chunks/0',0]]){
    const plan=globalThis.syncPlan={overhead:20,left,path,attempts:0};
    calls=0;
    let shown=0,longest=0,done=false;
    const live=await openJournal({renew:async()=>undefined});
    const waiting=new Set();
    onCall=()=>{
      if(waiting.size)return;
      const from=calls;
      // Every command also leaves something new to send.
      if(writes&&!done)plan.left++;
      const p=live.request({op:'show'}).then(r=>{
        assert.equal(r.value,'shown');
        waiting.delete(p);
        if(!done){shown++;longest=Math.max(longest,calls-from);}
      });
      waiting.add(p);
    };
    const result=await live.request({op:'sync'},'fresh');
    done=true;
    assert.equal(result.value,'synced');
    assert(writes||plan.left===0);
    assert(plan.attempts>1&&shown>=plan.attempts-1);
    assert(longest<=65,'waited '+longest);
    assert(calls<2000,'sent '+calls);
    assert.equal(result.events.filter(e=>e.id==='same').length,1);
    assert.equal(result.events.filter(e=>e.type==='attempt').length,plan.attempts);
    onCall=undefined;
    await Promise.all(waiting);
    // Lock ends a sync that is waiting for its turn.
    Object.assign(plan,{left:300,slow:true});
    let locked;
    onCall=()=>{locked??=[live.request({op:'show'}),
      new Promise(resolve=>setTimeout(resolve,5)).then(()=>live.request({op:'lock'}))];};
    const stopped=await live.request({op:'sync'},'fresh');
    assert.equal(stopped.error.code,'E_LOCKED');
    assert((await locked[1]).ok);
    onCall=undefined;
    live.close();
    console.log('PASS sync gives way',{path,left,attempts:plan.attempts,shown,longest,requests:calls});
  }
  console.log('PASS client lock, upload cancellation, renewal, persistence and origin checks');
}finally{await rm(temp,{recursive:true,force:true});}
