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
import { openStore } from './storage.mjs';

let readResponse;
let token, renewal, active;
async function refresh(){
  active.canRenew=false;
  token=await new Promise(resolve=>{
    const timer=setTimeout(()=>finish(),10000);
    function finish(value){clearTimeout(timer);renewal=undefined;resolve(value);}
    renewal=finish;
    postMessage({type:'renew',id:active.id});
  });
  if(!token)throw Error('E_SYNC_AUTH');
}
// Requests which leave confirmed work behind: the next attempt does not repeat it.
const settled=/^\/(sync\/v\d+\/(.+\/)?(push|ack|snapshot)|blobs\/v\d+\/.+\/commit)$/;
async function send(method, path, body) {
  if (!token || !path.startsWith('/') || new URL(path,location.origin).origin !== location.origin)
    throw new Error('E_SYNC_AUTH');
  if(active.controller.signal.aborted)throw Error('E_CANCELLED');
  if(active.shouldYield())throw Error('E_YIELD');
  active.sent++;
  const res = await fetch(path, {
    method, redirect:'error', credentials:'omit', cache:'no-store', mode:'same-origin',
    headers:{Authorization:'Bearer '+token,'Content-Type':path.includes('/chunks/')?'application/octet-stream':'application/json'},
    body:body ?? undefined,
    signal:AbortSignal.any([active.controller.signal,AbortSignal.timeout(60000)])
  });
  if(res.status===401 && active.canRenew && !active.controller.signal.aborted){
    await res.body?.cancel();
    if(active.controller.signal.aborted)throw Error('E_CANCELLED');
    await refresh();
    // The core repeats the request once it knows whose session this is.
    return [401,new Uint8Array()];
  }
  if(res.ok&&method==='POST'&&settled.test(path.split('?')[0]))active.progressed=true;
  return [res.status, await readResponse(res)];
}
// Require an acknowledgement after every write. At most one chunk is in flight.
function portOutput(port,signal){
  function send(type,chunk){
    return new Promise((resolve,reject)=>{
      const abort=()=>finish(false);
      function finish(ok){
        signal.removeEventListener('abort',abort);
        port.onmessage=null;
        if(!ok||type!=='write')port.close();
        if(ok)resolve();else reject(Error('E_FILE'));
      }
      port.onmessage=({data})=>finish(data===true);
      if(signal.aborted)return abort();
      signal.addEventListener('abort',abort,{once:true});
      port.postMessage({type,chunk});
    });
  }
  return new WritableStream({write:chunk=>send('write',chunk),close:()=>send('close'),abort:()=>send('abort')});
}
function reject(code) { postMessage({type:'error',code}); }
const jspi=typeof WebAssembly.Suspending==='function' && typeof WebAssembly.promising==='function';
if(!navigator.locks || !navigator.storage?.getDirectory || (!jspi && (typeof SharedArrayBuffer!=='function'||!self.crossOriginIsolated)))
  reject('E_UNSUPPORTED');
else navigator.locks.request('privatale-journal-v1',{ifAvailable:true},async lock => {
  if (!lock) return reject('E_OTHER_TAB');
  ({readResponse}=await import('./host.mjs'));
  const core=jspi
    ?await (await import('./core.mjs')).connect(await openStore(),send)
    :await (await import('./bridge.mjs')).connectBridge(new Worker(new URL('./engine.mjs',import.meta.url),{type:'module'}),send);
  let queue=[], running=false, epoch=0;
  // A sync gives way to waiting commands at its next request and then starts
  // again from what it has recorded. Every attempt may send more requests
  // undisturbed than the one before, so that every sync ends: twice as many
  // when it settled nothing, else a few more. New entries settle too, so
  // settled work alone does not show that the end comes closer.
  async function run(job) {
    const {id,command,canRenew,queued}=job;
    const op=command.op;
    const sync=op==='sync';
    active={id,canRenew,sent:0,controller:new AbortController(),
      interruptible:!!command.output||['attachment-add','sync','attachment-get','attachment-preview','backup','export-json'].includes(op),
      shouldYield(){return this.yielded||=sync&&this.sent>=job.undisturbed&&queue.some(next=>next.command.op!=='sync');}};
    token = job.bearer;
    try {
      if(active.interruptible && queued!==epoch){
        postMessage({type:'reply',id,response:{ok:false,error:{code:'E_LOCKED'},events:job.events}});
        return;
      }
      if(command.output instanceof MessagePort)command.output=portOutput(command.output,active.controller.signal);
      if (op === 'takeover') command.origin = location.origin;
      const response = await core.request(command,active.controller.signal);
      if(sync){
        const seen=new Set();
        response.events=job.events=[...job.events,...response.events]
          .filter(event=>{const key=JSON.stringify(event);return !seen.has(key)&&seen.add(key);});
        if(active.yielded&&!active.controller.signal.aborted&&response.error?.code!=='E_WORKER'){
          job.undisturbed=Math.max(8,active.progressed?job.undisturbed+2:2*job.undisturbed);
          job.bearer=token;
          queue.push(job);
          return;
        }
      }
      postMessage({type:'reply', id, response});
      if (response.error?.code === 'E_WORKER') self.close();
    } finally { token = active = undefined; }
  }
  async function drain() {
    if(running)return;
    running=true;
    try {while(queue.length)await run(queue.shift());}
    catch {reject('E_WORKER'); self.close();}
    finally {running=false;}
  }
  self.onmessage = ({data:{id,command,bearer,type,canRenew}}) => {
    if(type==='renew'){
      if(active?.id===id)renewal?.(bearer);
      return;
    }
    if(command.op==='lock'){
      epoch++;
      if(active?.interruptible){active.controller.abort(); renewal?.();}
    }
    queue.push({id,command,bearer,canRenew,queued:epoch,undisturbed:0,events:[]});
    void drain();
  };
  postMessage({type:'ready', coreApiVersion:core.coreApiVersion});
  // The dedicated Worker lifetime bounds the Web Lock and all OPFS handles.
  await new Promise(() => {});
}).catch(() => reject('E_STORE'));
