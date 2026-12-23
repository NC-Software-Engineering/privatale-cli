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
// Only the nested Wasm worker waits. Its parent owns fetch, cancellation,
// token renewal and the output stream. One request at a time, no replay.
import {beginFiles,endFiles,filePort} from './host.mjs';

export function blockingPort(post){
  return (...args)=>{
    const capacity=args[0]==='file'?(args[1]?0:args[3]):16<<20;
    const buffer=new SharedArrayBuffer(12+capacity);
    const header=new Int32Array(buffer,0,3);
    post({args,buffer});
    if(Atomics.wait(header,0,0,90000)==='timed-out')throw Error('E_WORKER');
    const [state,status,size]=header;
    if(state!==1)throw Error(state===-2?'E_SYNC_AUTH':state===-3?'E_SYNC_PROTOCOL':'E_IO');
    const bytes=new Uint8Array(buffer,12,size);
    const result=bytes.slice();
    bytes.fill(0);
    return [status,result];
  };
}
async function respond({args,buffer},send){
  const header=new Int32Array(buffer,0,3);
  let state=1;
  try{
    const [status,data]=args[0]==='file'?[0,await filePort(...args.slice(1))]:await send(...args);
    if(data.length>buffer.byteLength-12)throw Error('E_SYNC_PROTOCOL');
    new Uint8Array(buffer,12).set(data);
    if(args[0]==='file')data.fill(0);
    header[1]=status;
    header[2]=data.length;
  }catch(e){state=e.message==='E_SYNC_AUTH'?-2:e.message==='E_SYNC_PROTOCOL'?-3:-1;}
  Atomics.store(header,0,state);
  Atomics.notify(header,0);
}
export async function connectBridge(worker,send){
  let complete,dead=false;
  const failure={ok:false,error:{code:'E_WORKER'},events:[]};
  const ready=new Promise((resolve,reject)=>{
    const fail=()=>{dead=true;worker.terminate();reject(Error('E_STORE'));complete?.(failure);};
    worker.onerror=worker.onmessageerror=fail;
    worker.onmessage=({data})=>{
      if(data.buffer)void respond(data,send);
      else if(data.version)resolve(data.version);
      else if(data.response)complete?.(data.response);
      else fail();
    };
  });
  const coreApiVersion=await ready;
  async function request(command,signal){
    if(dead)return failure;
    const fileError={ok:false,error:{code:'E_FILE'},events:[]};
    let result;
    try{
      const input=await beginFiles(command,signal);
      result=dead?failure:await new Promise(resolve=>{
        complete=resolve;
        worker.postMessage(input);
      });
    }catch{result=fileError;}
    finally{
      complete=undefined;
      try{await endFiles(result?.ok===true);}catch{result=fileError;}
    }
    return result;
  }
  return {coreApiVersion,request};
}
