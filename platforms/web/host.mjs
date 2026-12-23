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
// Imported by the generated glue. Each Worker owns one instance.
const decoder = new TextDecoder('utf-8', { fatal: true });
const encoder = new TextEncoder();
let memory, storage, transport, response;
export function attach(exports, store, send) {
  memory = exports.memory;
  storage = store;
  transport = send;
}
function bytes(ptr, len) { return new Uint8Array(memory.buffer, ptr >>> 0, len); }
export function entropy(ptr, len) {
  try {
    const out = bytes(ptr, len);
    for (let i = 0; i < len; i += 65536) crypto.getRandomValues(out.subarray(i, i + 65536));
    return 0;
  } catch { return -1; }
}
export function clock_ms() { return Date.now(); }
function read(ptr, len) { return JSON.parse(decoder.decode(bytes(ptr, len))); }
function write(value) {
  response = encoder.encode(JSON.stringify(value));
  return response.byteLength;
}
export function io(ptr, len) {
  try { return write(storage(...read(ptr, len))); } catch(e) { return e.message==='E_STALE_REVISION'?-2:-1; }
}
export function row_io(action,id,ptr,len){
  try{
    if(action===0){
      const row=storage('next');
      if(!row)return 0;
      bytes(id,16).set(row[0]);
      response=row[1];
      return response.byteLength;
    }
    storage('put',bytes(id,16).slice(),action===1?bytes(ptr,len).slice():null);
    return 0;
  }catch{return -1;}
}
export const exchange = new WebAssembly.Suspending(async (ptr,len,body,size,status) => {
  try {
    const [code,data]=await transport(...read(ptr,len),body?bytes(body,size).slice():null);
    if(data.length>MAX_RESPONSE)return -3;
    new DataView(memory.buffer).setUint16(status>>>0,code,true);
    response=data instanceof Uint8Array?data:Uint8Array.from(data);
    return response.byteLength;
  } catch(error) {
    if(error.message==='E_SYNC_AUTH')return -2;
    if(error.message==='E_SYNC_PROTOCOL')return -3;
    return -1;
  }
});

// Match the native HTTP limit even without Content-Length or after decompression.
const MAX_RESPONSE=16<<20;
export async function readResponse(res){
  if(!res.body)return new Uint8Array();
  const reader=res.body.getReader();
  let total=0;
  let out=new Uint8Array(0);
  try {
    for(;;){
      const {done,value}=await reader.read();
      if(done)break;
      total+=value.byteLength;
      if(total>MAX_RESPONSE){
        await reader.cancel().catch(()=>{});
        throw Error('E_SYNC_PROTOCOL');
      }
      // Bound allocation even for a response split into many tiny chunks.
      if(total>out.length){
        const capacity=Math.min(MAX_RESPONSE,Math.max(4096,total,2*out.length));
        const grown=new Uint8Array(capacity);
        grown.set(out);
        out=grown;
      }
      out.set(value,total-value.byteLength);
    }
  }finally{reader.releaseLock();}
  return out.subarray(0,total);
}
export function receive(ptr, len) {
  if (!response || len !== response.byteLength) return -1;
  bytes(ptr, len).set(response);
  response = null;
  return 0;
}

let source, sink, cancelled, signal;
async function interruptible(work){
  const current=signal;
  if(!current)return work;
  let abort;
  try {
    return await Promise.race([work,new Promise((_,reject)=>{
      abort=()=>reject(Error('E_FILE'));
      if(current.aborted)abort();
      else current.addEventListener('abort',abort,{once:true});
    })]);
  } finally {current.removeEventListener('abort',abort);}
}
export async function beginFiles({file,output,...command},abortSignal) {
  signal=abortSignal;
  source=file;
  sink=output?.getWriter();
  cancelled=false;
  if(command.op==='attachment-add' && !(file instanceof Blob))throw Error('E_FILE');
  if(file) {
    command.size=String(file.size);
    if(/^image\/(png|jpeg|webp|gif)$/i.test(file.type||command.mime||'') && typeof createImageBitmap==='function'){
      let image;
      try {
        image=await interruptible(createImageBitmap(file,{resizeWidth:160,resizeQuality:'high'}));
        const height=Math.max(1,Math.min(160,image.height));
        const width=Math.max(1,Math.round(image.width*height/image.height));
        const canvas=new OffscreenCanvas(width,height);
        canvas.getContext('2d').drawImage(image,0,0,width,height);
        const preview=await interruptible(canvas.convertToBlob({type:'image/jpeg',quality:0.72}));
        command.preview=Array.from(new Uint8Array(await interruptible(preview.arrayBuffer())));
      } catch {
        // Previews are optional. Keep the original file on decoder or canvas errors.
        delete command.preview;
      } finally {image?.close();}
    }
  }
  if(signal?.aborted)throw Error('E_FILE');
  return command;
}
export async function endFiles(ok){
  const stream=sink;
  source=sink=signal=undefined;
  response?.fill(0);
  response=null;
  if(stream) {
    try { if(ok&&!cancelled)await stream.close();else await stream.abort(); }
    finally {stream.releaseLock();}
  }
}
export const file_io=new WebAssembly.Suspending(async(mode,offset,ptr,len)=>{
  try {
    if(mode===0){
      const chunk=await interruptible(source.slice(offset,offset+len).arrayBuffer());
      if(chunk.byteLength!==len)return -1;
      const input=new Uint8Array(chunk);
      bytes(ptr,len).set(input);
      input.fill(0);
    } else await sink.write(bytes(ptr,len).slice());
    return 0;
  }catch{cancelled=true;return -1;}
});
export function cache_io(action,key,n,ptr,len) {
  try {
    const name=Array.from(bytes(key,16)).join('.')+'/'+n;
    const value=storage('cache',action,name,bytes(ptr,len));
    if(action===1||action===3||action===8){
      if(!value)return 0;
      if(value.length>len)return -1;
      bytes(ptr,len).set(value);
      return value.length;
    }
    return 0;
  }catch{return -1;}
}
