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
// Call from a user gesture. Absence of the API never implies durability.
export async function storagePersistence(request=false) {
  try {
    const store=navigator.storage;
    if(await store?.persisted?.())return 'persistent';
    if(request && store?.persist)return await store.persist()?'persistent':'best-effort';
    return store?.persisted?'best-effort':'unknown';
  }catch{return 'unknown';}
}

// The host supplies prior enrollment from outside this origin, if known.
export async function storageStatus(journal,{request=false,previouslyEnrolled=false}={}){
  const persistence=await storagePersistence(request);
  const state=await journal.request({op:'status'});
  const profile=state.ok&&state.value==='unlocked'?await journal.request({op:'profile-status'}):undefined;
  const unsent=profile?.ok?profile.value.unsent:null;
  const warnings=[];
  if(persistence!=='persistent')warnings.push('eviction-risk');
  if(unsent!=null && unsent!=='0')warnings.push('unsent-changes');
  if(previouslyEnrolled&&state.ok&&state.value==='uninitialized')warnings.push('possible-data-loss');
  return {persistence,unsent,warnings};
}

function start(renew) {
  return new Promise((resolve,reject) => {
    const worker = new Worker(new URL('./worker.mjs',import.meta.url),{type:'module'});
    let serial = 0, closed = false;
    const pending = new Map();
    function stop(code='E_WORKER') {
      closed = true;
      worker.terminate();
      for (const complete of pending.values()) complete({ok:false,error:{code},events:[]});
      pending.clear();
      reject({code});
    }
    function request(command,bearer) {
      if (closed) return Promise.resolve(failed());
      const id = ++serial;
      return new Promise(resolve => {
        pending.set(id,resolve);
        try {worker.postMessage({id,command,bearer,canRenew:!!renew},command.output?[command.output]:[]);}
        catch {
          // Some engines can transfer ports but cannot transfer streams.
          // Only retry a synchronous clone failure, before the Worker sees it.
          let writer,channel;
          try {
            writer=command.output.getWriter();
            channel=new MessageChannel();
            const {port1,port2}=channel;
            let ended=false;
            pending.set(id,reply=>{
              port1.close();
              if(!ended)void writer.abort().catch(()=>{});
              writer.releaseLock();
              resolve(reply);
            });
            port1.onmessage=async({data})=>{
              try {
                if(data.type==='write')await writer.write(data.chunk);
                else if(data.type==='close')await writer.close();
                else await writer.abort();
                ended=data.type!=='write';
                port1.postMessage(true);
              } catch {port1.postMessage(false);}
            };
            worker.postMessage({id,command:{...command,output:port2},bearer,canRenew:!!renew},[port2]);
          } catch {
            pending.get(id)?.(failed('E_FILE'));
            pending.delete(id);
            if(!channel)writer?.releaseLock();
          }
        }
      });
    }
    worker.onerror = event => { event.preventDefault(); stop('E_WORKER'); };
    worker.onmessageerror = () => stop();
    worker.onmessage = ({data}) => {
      if (closed) return;
      if (data.type === 'renew' && pending.has(data.id) && renew) {
        Promise.resolve().then(()=>renew()).catch(()=>undefined).then(bearer=>{
          if (!closed && pending.has(data.id))
            worker.postMessage({type:'renew',id:data.id,bearer:typeof bearer==='string'?bearer:undefined});
        }).catch(()=>stop());
      }
      if (data.type === 'error') stop(data.code);
      if (data.type === 'ready') resolve({coreApiVersion:data.coreApiVersion, request, close:()=>stop()});
      if (data.type === 'reply') {
        pending.get(data.id)?.(data.response);
        pending.delete(data.id);
        if (data.response.error?.code === 'E_WORKER') stop('E_WORKER');
      }
    };
  });
}

function failed(code='E_WORKER'){return {ok:false,error:{code},events:[]};}

export async function openJournal({renew}={}) {
  let active=await start(renew), closed=false, starting, locking;
  const coreApiVersion=active.coreApiVersion;
  async function restart(){
    // Termination releases the old Worker's Web Lock asynchronously.
    for(let i=0;!closed;i++){
      try {
        const next=await start(renew);
        if(closed || next.coreApiVersion!==coreApiVersion){next.close();throw {code:'E_WORKER'};}
        active=next;
        return;
      } catch(e){
        if(e.code!=='E_OTHER_TAB'||i>=10)throw e;
        await new Promise(resolve=>setTimeout(resolve,25));
      }
    }
  }
  async function request(command,bearer){
    while(locking)await locking;
    if(closed)return failed();
    if(!active){
      starting??=restart().finally(()=>{starting=undefined;});
      try{await starting;}catch(e){return failed(e.code);}
      if(closed)return failed();
      if(locking||!active)return request(command,bearer);
    }
    const current=active;
    const pending=current.request(command,bearer);
    if(command.op!=='lock')return pending;
    locking=pending.then(reply=>{
      if(reply.ok){current.close();active=undefined;}
      return reply;
    }).finally(()=>{locking=undefined;});
    return locking;
  }
  return {coreApiVersion,request,close(){closed=true;active?.close();}};
}
