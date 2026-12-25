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
// This function also runs inside the synthetic browser tab. Keep it self-contained.
export async function scale(run,password,code,start,end,report,seedOnly=false,progress=()=>{}){
  const now=()=>performance.now();
  const timed=async(op,args,kind=op)=>{
    const t=now();
    const result=await run(op,args);
    report({records:end,operation:kind,ms:Math.round(now()-t)});
    return result;
  };
  const entry=n=>({
    date:'2031-07-20',
    body:'ScaleToken'+n+' '+('София Café 東京 snow—moon 2048 Αθήνα İstanbul हिन्दी Straße. ').repeat(10),
    tags:n%100===0?['ScaleTag']:[]
  });
  const began=now();
  for(let i=start+1;i<end+Number(seedOnly);i++){
    progress(i,'add');
    await run('add',entry(i));
    if(i%128===0){progress(i,'sync');await run('sync');}
    if(i%1000===0)report({operation:'seed',records:i,ms:Math.round(now()-began)});
  }
  if(seedOnly)return;
  progress(end,'sync');
  await run('sync');
  const id=await timed('add',entry(end));
  await timed('sync');
  await run('lock');
  await timed('unlock',{password});
  for(const [kind,query,count] of [['exact','ScaleToken'+end,1],['prefix','scaletoken*',end],
      ['phrase','"София Café"',end],['tag','tag:ScaleTag',Math.floor(end/100)]]){
    for(let i=0;i<3;i++){
      const {ids}=await timed('search',{query},kind+'-'+i);
      if(ids.length!==Math.min(100,count)||new Set(ids).size!==ids.length||(count<=100&&!ids.includes(id)))throw Error('search mismatch '+kind);
    }
  }
  if(end===10000){
    const file=new Blob([new Uint8Array(8*1024*1024)]);
    await timed('attachment-add',{id,revision:(await run('show',{id})).revision,file,mime:'application/octet-stream'});
    await timed('sync',{},'upload');
    for(const op of ['backup','export-json']){
      let bytes=0;
      const {promise,resolve}=Promise.withResolvers();
      const output=new WritableStream({close:()=>resolve(true),abort:()=>resolve(false),async write(chunk){
        bytes+=chunk.byteLength;
        await new Promise(resolve=>setTimeout(resolve,1));
      }});
      await timed(op,op==='backup'?{code,output}:{confirmed:true,output});
      if(!await promise||!bytes)throw Error('empty archive');
      report({records:end,operation:op+'-bytes',bytes});
    }
  }
  return id;
}

// Run outside the timed interval. A successful search only checks one page.
export async function verifyScale(run,count,summary){
  for(const name of ['journal','tags','contacts','finance']){
    const stream=summary[name];
    if(stream.pendingDependencies||stream.needsReview||
       ['parked','quarantined','rejected','held','mediaHeld'].some(k=>stream[k]!=='0'))
      throw Error('unresolved sync '+name);
  }
  if((await run('profile-status')).unsent!=='0'||(await run('upload-status')).length)
    throw Error('pending changes');
  const ids=new Set();
  let cursor;
  do{
    const page=await run('calendar',{page:{cursor,limit:1000}});
    if(!page.items.length&&page.nextCursor)throw Error('empty page');
    for(const row of page.items){
      if(ids.has(row.id)||row.date!=='2031-07-20'||row.deleted||ids.size>=count)
        throw Error('unexpected calendar row');
      ids.add(row.id);
    }
    cursor=page.nextCursor;
  }while(cursor);
  if(ids.size!==count)throw Error('incomplete calendar');
  return ids.size;
}


// All batches stay inside a single synthetic page. Poll a short expression
// instead of keeping a WebDriver HTTP request open during slow OPFS work.
// The start command is never retried, even when its reply is lost.
export async function browserBatch(evaluate,from,to,seedOnly,auth,{now=Date.now,
  wait=ms=>new Promise(resolve=>setTimeout(resolve,ms)),log=console.log}={}){
  const begin=now();
  const started=await evaluate(`(()=>{
    if(globalThis.fixtureBatch)return false;
    const fixtureAuth=${JSON.stringify(auth)};
    const job=globalThis.fixtureBatch={record:${from+1},op:'add',state:'pending'};
    const rows=[];
    const run=async(op,args={})=>{
      job.op=op;
      const reply=await journal.request({op,...args},fixtureAuth.bearer);
      if(!reply.ok){
        job.code=reply.error?.code;
        throw Error('rejected operation');
      }
      return reply.value;
    };
    (${scale})(run,fixtureAuth.password,fixtureAuth.code,${from},${to},
      row=>rows.push(row),${seedOnly},(record,op)=>{job.record=record;job.op=op;})
      .then(id=>Object.assign(job,{state:'done',id,rows}),()=>{job.state='failed';});
    return true;
  })()`);
  if(!started)throw Error('batch already active');
  let previous,changed=begin,printed=begin;
  for(;;){
    await wait(1000);
    const job=await evaluate(`(()=>{
      const job=globalThis.fixtureBatch;
      if(job?.state!=='pending')delete globalThis.fixtureBatch;
      return job||null;
    })()`);
    if(!job)throw Error('batch page lost');
    if(job.state==='done')return job;
    const record=Number.isSafeInteger(job.record)?job.record:0;
    const op=['add','sync','lock','unlock','search','attachment-add','show','backup','export-json'].includes(job.op)
      ? job.op:'unknown';
    const progress=record+' '+op;
    const time=now();
    if(progress!==previous){previous=progress;changed=time;}
    if(job.state==='failed'){
      const code=/^E_[A-Z_0-9]{1,48}$/.test(job.code||'')?job.code:'check';
      throw Error('batch failed '+progress+' '+code);
    }
    if(time-printed>=20000){
      log('progress',progress,'elapsed ms',time-begin);
      printed=time;
    }
    if(time-changed>(seedOnly?180000:600000))throw Error('batch stalled '+progress);
  }
}
