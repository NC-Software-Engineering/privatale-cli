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
import {contract,extraCommands} from './contract.mjs';
import {content,exchangeJournal,exchangeModules,snapshot,recoverJournal,evictJournal} from './journal-check.mjs';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {sqliteAdapter,checkInterrupt} from './interrupt.mjs';
import {resolve,join} from 'node:path';
import {cpSync,readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
const out = resolve(process.argv[2]);
const {storage} = await import(join(out,'storage.mjs'));
const {connect} = await import(join(out,'core.mjs'));
const temp = mkdtempSync(join(tmpdir(),'journal-'));
const token = 'synthetic-session';
writeFileSync(join(temp,'token'),token,{mode:0o600});
const second = 'second-session';
writeFileSync(join(temp,'second'),second,{mode:0o600});
const third='recovery-session';
writeFileSync(join(temp,'third'),third,{mode:0o600});
const renewal='synthetic-replacement';
const revokeFile=join(temp,'revoked');
writeFileSync(join(temp,'renewal'),renewal,{mode:0o600});
const foreign='unrelated-session';
writeFileSync(join(temp,'foreign'),foreign,{mode:0o600});
const server = spawn(process.argv[3],[join(temp,'token'),join(temp,'second'),join(temp,'third'),join(temp,'renewal'),'--other-owner',join(temp,'foreign')],{env:{...process.env,B32_TEST_REVOKE_FILE:revokeFile},stdio:['pipe','pipe','inherit']});
const lines = createInterface({input:server.stdout})[Symbol.asyncIterator]();
const db = new DatabaseSync(':memory:');
const adapter=(db,media=db)=>sqliteAdapter(storage,db,media);
const media=new DatabaseSync(':memory:');
const password='Only for synthetic tests 2026!';
let trace='';
try {
  const transport = token => async(method,path,body)=>{
    if(body)body=Array.from(body);
    if(!process.argv.includes('--measure')&&!process.argv.includes('--scale'))trace+=JSON.stringify([method,path,body]);
    server.stdin.write(JSON.stringify([method,path,token,body??[]])+'\n');
    return JSON.parse((await lines.next()).value);
  };
  const bytes = readFileSync(join(out,'privatale_wasm_bg.wasm'));
  const {readResponse,beginFiles,endFiles}=await import(join(out,'host.mjs'));
  assert.deepEqual(await readResponse(new Response(Uint8Array.of(7))),Uint8Array.of(7));
  const fragments=new ReadableStream({start(controller){
    for(let i=0;i<8193;i++)controller.enqueue(Uint8Array.of(i));
    controller.close();
  }});
  assert.deepEqual(await readResponse(new Response(fragments)),Uint8Array.from({length:8193},(_,i)=>i));
  const large=new ReadableStream({start(controller){
    controller.enqueue(new Uint8Array(16<<20));
    controller.enqueue(Uint8Array.of(0));
  }});
  await assert.rejects(readResponse(new Response(large)),/E_SYNC_PROTOCOL/);
  const compressed=await new Response(new Blob([new Uint8Array((16<<20)+1)]).stream()
    .pipeThrough(new CompressionStream('gzip'))).arrayBuffer();
  const expanded=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
  await assert.rejects(readResponse(new Response(expanded,{headers:{'Content-Length':String(compressed.byteLength)}})),/E_SYNC_PROTOCOL/);
  const decoder=globalThis.createImageBitmap;
  globalThis.createImageBitmap=()=>new Promise(()=>{});
  const controller=new AbortController();
  const stalled=beginFiles({op:'attachment-add',file:new Blob(['abc'],{type:'image/png'})},controller.signal);
  controller.abort();
  await assert.rejects(stalled,/E_FILE/);
  await endFiles(false);
  globalThis.createImageBitmap=async()=>{throw Error('invalid image');};
  const command=await beginFiles({op:'attachment-add',file:new Blob(['abc'],{type:'image/png'})});
  assert.equal(command.size,'3');
  assert.equal(command.preview,undefined);
  await endFiles(true);
  globalThis.createImageBitmap=decoder;
  const old=adapter(db);
  old('cache',2,'1/0',Uint8Array.of(7));
  const disk=adapter(db,media);
  assert.equal(disk('cache',3,'1/0')[0],7);
  assert.equal(db.prepare("SELECT count(*) n FROM sqlite_master WHERE name='chunks'").get().n,0);
  media.exec("CREATE TRIGGER unchanged BEFORE INSERT ON chunks BEGIN SELECT RAISE(ABORT,'rewritten'); END");
  assert.equal(disk('cache',3,'1/0')[0],7);
  media.exec('DROP TRIGGER unchanged');
  disk('cache',6,'1/0');
  disk('begin','synthetic','0');
  disk('put',new Uint8Array(16),Uint8Array.of(9));
  disk('rollback');
  assert.equal(disk('begin','synthetic',null),'0');
  assert.equal(disk('next'),null);
  disk('finish','synthetic');
  let current=transport(token);
  let written=0;
  const opens={};
  function measured(op,stream,value,...args){
    if(op==='begin'&&value===null)opens[stream]=(opens[stream]||0)+1;
    if(op==='put')written+=value?.length||0;
    return disk(op,stream,value,...args);
  }
  if(process.argv.includes('--no-jspi')){
    const {checkBridge}=await import('./bridge.mjs');
    await checkBridge(out,current,password);
  }else{
  const core = await connect(measured,(...args)=>current(...args),bytes);
  assert.equal(core.coreApiVersion,6);
  const schema=contract(readFileSync(join(out,'client.d.mts'),'utf8'));
  async function run(op,args={},error) {
    const response=await core.request({op,...args});
    schema.reply(op,response,args);
    const changes=response.events.filter(e=>e.type==='documentChanged');
    assert.equal(new Set(changes.map(e=>e.stream+'/'+e.id)).size,changes.length);
    if(error && op!=='sync')assert.equal(changes.length,0,op);
    if(!error && /^(contact-(create|set|resolve|delete)|finance-(account|posting|correct|resolve)|tag-(create|rename|move|delete))$/.test(op)){
      const stream=op.startsWith('contact')?'contacts':op.startsWith('finance')?'finance':'tags';
      assert.equal(changes.filter(e=>e.stream===stream&&e.id===response.value.id).length,1,op);
    }
    if(!error && op==='finance-account' && args.tag==='NestedFinance')
      assert.deepEqual(changes.map(e=>e.stream).sort(),['finance','tags']);
    if(op==='set-tag')assert.deepEqual(changes.map(e=>e.stream),error?[]:['journal']);
    if (error) {
      assert(!response.ok && response.error.code===error,op+' '+response.error?.code);
      assert.deepEqual(Object.keys(response.error),['code']);
    } else assert(response.ok,op+' '+response.error?.code);
    return response.value;
  }
  await run('list',{},'E_LOCKED');
  const names=await run('capabilities');
  const declarations=readFileSync(join(out,'client.d.mts'),'utf8');
  for(const kind of ['Inputs','Results']){
    const block=declarations.split('export interface '+kind+' {')[1].split('\n}')[0];
    assert.deepEqual(names,[...block.matchAll(/^  '([a-z-]+)':/gm)].map(x=>x[1]).sort());
  }
  assert.equal(await run('status'),'uninitialized');
  for(const op of names){
    if(['lock','status','capabilities','create','join','attachment-add'].includes(op))continue;
    await run(op,{},op==='unlock'?'E_NO_ACCOUNT':'E_LOCKED');
  }
  await run('attachment-add',{},'E_FILE');
  const random=crypto.getRandomValues;
  try {
    for(const fail of [()=>{throw Error()},buf=>buf.fill(0)]){
      crypto.getRandomValues=fail;
      await run('create',{password},'E_ENTROPY');
      assert.equal(await run('status'),'uninitialized');
    }
  } finally {crypto.getRandomValues=random;}
  const {code}=await run('create',{password});
  await run('list',{},'E_PROFILE_CONFIRM_REQUIRED');
  await run('confirm',{code:'a'.repeat(64)},'E_RECOVERY_CODE');
  assert.equal((await run('profile-status')).confirmed,false);
  for(const separator of ['\t','\n','–','\u00a0']){
    await run('confirm',{code:code+separator},'E_RECOVERY_CODE');
  }
  await run('confirm',{code:' -'+code.toUpperCase()+'- '});
  assert.equal((await run('profile-status')).formatChecked,true);
  if(process.argv.includes('--scale')){
    const {scale,verifyScale}=await import('./scale.mjs');
    const report=row=>console.log(JSON.stringify({...row,processPeakKiB:process.resourceUsage().maxRSS}));
    let start=0;
    const recovery=process.argv.includes('--recover');
    for(const end of recovery?[10000]:[10000,50000]){
      const root=await scale(run,password,code,start,end,report);
      report({operation:'verified',records:await verifyScale(run,end,await run('sync'))});
      if(recovery){
        await run('lock');
        const fresh=join(temp,'restore');
        cpSync(out,fresh,{recursive:true});
        const restoredDB=new DatabaseSync(':memory:');
        try {
          const restored=await (await import(join(fresh,'core.mjs'))).connect(adapter(restoredDB),transport(third),bytes);
          const read=async(op,args={})=>{
            const r=await restored.request({op,...args});
            assert(r.ok,op+' '+r.error?.code);
            return r.value;
          };
          const since=performance.now();
          await read('join',{password,code});
          const summary=await read('sync');
          assert((await read('search',{query:'ScaleToken10000'})).ids.includes(root));
          const [file]=await read('attachment-list',{id:root});
          let received=0;
          const output=new WritableStream({async write(chunk){
            assert(chunk.every(b=>b===0));
            received+=chunk.byteLength;
            await new Promise(resolve=>setTimeout(resolve,1));
          }});
          await read('attachment-get',{id:root,attachment:file.id,output});
          assert.equal(received,8*1024*1024);
          report({records:end,operation:'recovery-with-download',ms:Math.round(performance.now()-since),received});
          report({operation:'verified-recovery',records:await verifyScale(read,end,summary)});
        } finally {restoredDB.close();}
      }
      start=end;
    }
  }else if(process.argv.includes('--measure')){
    let records=0;
    async function measure(op,args={}){
      written=0;
      const start=performance.now();
      await run(op,args);
      console.log(JSON.stringify({records,op,bytes:written,ms:+(performance.now()-start).toFixed(2),opens,peakKiB:process.resourceUsage().maxRSS}));
    }
    const add={date:'2026-03-20',body:'synthetic'.repeat(12)};
    await run('sync');
    const initial={...opens};
    for(const size of [10,100,1000]){
      while(records<size-1){
        await run('add',add);
        if(++records%50===0)await run('sync');
      }
      await run('sync');
      records++;
      await measure('add',add);
      await measure('sync');
      await measure('backup',{code,output:new WritableStream()});
      assert.deepEqual(opens,initial);
    }
    process.exitCode=0;
    server.stdin.end();
    server.kill();
    rmSync(temp,{recursive:true,force:true});
    process.exit(0);
  }
  if(process.argv.includes('--scale')){server.stdin.end();server.kill();rmSync(temp,{recursive:true,force:true});process.exit(0);}
  if(!process.argv[4])await checkInterrupt(db,out,password);
  const date='2026-03-20', name='Write failure';
  for(const [stream,op,args] of [
    ['journal','add',{date,body:name}],['tags','tag-create',{name}],
    ['contacts','contact-create',{date,name}],['finance','finance-account',{date,name,currency:'EUR',scale:2}]
  ]){
    const baseline=(await run('profile-status')).unsent;
    db.exec("CREATE TRIGGER quota BEFORE INSERT ON records WHEN NEW.stream='"+stream+"' BEGIN SELECT RAISE(ABORT,'quota'); END");
    await run(op,args,'E_STORE');
    db.exec('DROP TRIGGER quota');
    const old=db.prepare("SELECT generation FROM control WHERE stream=?").get(stream)?.generation;
    db.prepare("INSERT OR REPLACE INTO control VALUES(?,'9999999')").run(stream);
    await run(op,args,'E_STALE_REVISION');
    if(old===undefined)db.prepare('DELETE FROM control WHERE stream=?').run(stream);
    else db.prepare('UPDATE control SET generation=? WHERE stream=?').run(old,stream);
    assert.equal((await run('profile-status')).unsent,baseline);
  }
  console.log('PASS quota and stale generation in all four streams');
  const updated='Néw local synthetic password 2026!';
  await run('change-password',{password:'incorrect',newPassword:updated},'E_UNLOCK');
  db.exec("CREATE TRIGGER broken BEFORE UPDATE ON profile BEGIN SELECT RAISE(ABORT,'failure'); END");
  await run('change-password',{password,newPassword:updated},'E_STORE');
  db.exec('DROP TRIGGER broken');
  await run('lock');
  await run('unlock',{password});
  await run('change-password',{password,newPassword:updated});
  await run('lock');
  await run('unlock',{password},'E_UNLOCK');
  await run('unlock',{password:updated.normalize('NFD')},'E_UNLOCK');
  await run('unlock',{password:updated});
  await run('change-password',{password:updated,newPassword:password});
  if(['--fields','--public-fields'].includes(process.argv[4])){
    const visible=process.argv[4]==='--public-fields';
    const date='2026-03-21';
    const name='SyntheticSecret8242';
    const amount='79138.24';
    const person=await run('contact-create',{date,name});
    const details=['sensitive938@example.invalid','+359888000938'];
    for(const [i,field] of ['email','phone'].entries()){
      const changed=await run('contact-set',{id:person.id,field,value:details[i]});
      assert.equal(JSON.stringify(changed).includes(details[i]),visible);
    }
    const account=await run('finance-account',{date,name,currency:'EUR',scale:2});
    const income=await run('finance-posting',{date,credit:account.id,amount});
    const contains=(v,x)=>JSON.stringify(v).includes(x);
    for(const [item,secret] of [[person,name],[account,name],[income,amount]])assert.equal(contains(item,secret),visible);
    for(const [op,id,secret] of [
      ['contact-show',person.id,name],['contact-list',person.id,name],
      ['finance-show',account.id,name],['finance-list',account.id,name],
      ['finance-show',income.id,amount],['finance-balance',account.id,amount]]){
      for(const showSensitive of [undefined,false,'true',true]){
        const view=await run(op,{id,showSensitive});
        // Ordinary list rows are metadata-only. The test descriptors add
        // sensitive projections only on explicit boolean consent.
        const expected=visible?!op.endsWith('-list'):showSensitive===true;
        assert.equal(contains(view,secret),expected,op);
        if(op.startsWith('contact-'))for(const v of details)assert.equal(contains(view,v),expected,op);
      }
    }
    for(const includeSensitive of [false,true]){
      const chunks=[];
      await run('export-json',{confirmed:true,includeSensitive,output:new WritableStream({write:b=>chunks.push(b)})});
      const data=await new Blob(chunks).text();
      for(const secret of [name,amount,...details])assert.equal(data.includes(secret),visible||includeSensitive);
    }
    console.log('PASS',visible?'public':'sensitive','Worker fields, balances and export');
  } else {
  assert.deepEqual(await run('markdown',{body:'**hi** and `code`'}),{
    roots:[0],nodes:[
      {node:{open:'paragraph'},children:[1,3,4]},
      {node:{open:'strong'},children:[2]},
      {node:{text:'hi'},children:[]},
      {node:{text:' and '},children:[]},
      {node:{code:'code'},children:[]}
    ]
  });
  assert.deepEqual(await run('markdown',{body:'> **hi**\n\n---'}),{
    roots:[0,4],nodes:[
      {node:{open:'quote'},children:[1]},
      {node:{open:'paragraph'},children:[2]},
      {node:{open:'strong'},children:[3]},
      {node:{text:'hi'},children:[]},
      {node:'rule',children:[]}
    ]
  });
  assert.deepEqual(await run('markdown',{body:''}),{roots:[],nodes:[]});
  const tree=await run('markdown',{body:'42. item'});
  assert.equal(tree.nodes[tree.roots[0]].node.open.list,'42');
  const body='BrowserCanary537b лято';
  const id=await run('add',{date:'2026-03-20',body,tags:['Синьо']});
  assert.equal((await run('show',{id})).revision,'1');
  assert.deepEqual((await run('search',{query:'tag:Синьо лят*'})).ids,[id]);
  await run('edit',{id,revision:'2',body},'E_STALE_REVISION');
  const [summary]=await run('summaries',{ids:[id]});
  assert.deepEqual([summary.id,summary.excerpt,summary.tags.map(t=>t.name)],[id,body,['Синьо']]);
  assert(Math.abs(Number(summary.createdAt)-Date.now()/1000)<3600);
  await run('summaries',{},'E_USAGE');
  await run('summaries',{ids:Array(201).fill(id)},'E_USAGE');
  await run('sync');
  assert.equal((await run('devices')).length,1);
  await run('lock');
  await run('show',{id},'E_LOCKED');
  await run('unlock',{password:password+'bad'},'E_UNLOCK');
  await run('unlock',{code});
  assert.equal((await run('show',{id})).body,body);
  await run('remove',{id,revision:'1'});
  assert.equal((await run('trash-list')).items.length,1);
  await run('trash-restore',{id,revision:'2'});
  await run('sync');
  const file=new Blob([body.repeat(5000)]);
  const aid=await run('attachment-add',{id,revision:'3',file,name:'test.bin',mime:'application/octet-stream'});
  assert.equal((await run('attachment-list',{id}))[0].id,aid);
  async function download(attachment){
    const chunks=[];
    await run('attachment-get',{id,attachment,output:new WritableStream({write:b=>chunks.push(b)})});
    assert.equal(await new Blob(chunks).text()===body.repeat(5000),true);
  }
  await run('attachment-get',{id,attachment:aid,output:new WritableStream({
    write(){throw Error('closed sink');}
  })},'E_FILE');
  await run('media-cache',{bytes:'0'});
  await run('media-cache',{bytes:'200000'});
  const reads=()=>trace.split('/chunks/').length;
  await download(aid);
  const hits=reads();
  await download(aid);
  assert.equal(reads(),hits);
  media.exec('UPDATE chunks SET body=zeroblob(length(body))');
  await run('attachment-get',{id,attachment:aid,output:new WritableStream()},'E_MEDIA');
  await download(aid);
  assert(reads()>hits);
  const another=await run('attachment-add',{id,revision:'4',file,mime:'application/octet-stream'});
  await download(another);
  const before=reads();
  await download(aid);
  assert(reads()>before);
  await run('sync');
  const budget=2*media.prepare('SELECT length(body) AS n FROM chunks').get().n;
  await run('media-cache',{bytes:String(budget)});
  await download(another);
  await download(aid);
  const preview=[255,216,255,217];
  const newest=await run('attachment-add',{id,revision:'5',file,mime:'image/jpeg',preview});
  await download(newest);
  const readsAfterInsert=reads();
  await download(aid);
  assert.equal(reads(),readsAfterInsert);
  await download(another);
  assert(reads()>readsAfterInsert);
  await run('sync');
  console.log('PASS streaming and encrypted LRU refetch');
  const doc=await run('add',{date:'2026-03-23',body:'queued file'});
  const largeFile=new Blob([new Uint8Array((4<<20)+17).fill(77)]);
  const args={id:doc,revision:'1',file:largeFile,mime:'application/octet-stream'};
  const count=()=>db.prepare('SELECT count(*) n FROM outgoing').get().n;
  const online=current;
  let attempts=0;
  current=async()=>{attempts++;throw Error('offline');};
  for(const table of ['outgoing','records']){
    db.exec("CREATE TRIGGER quota BEFORE INSERT ON "+table+" BEGIN SELECT RAISE(ABORT,'quota'); END");
    await run('attachment-add',args,'E_STORE');
    db.exec('DROP TRIGGER quota');
    assert.equal(count(),0);
    assert.deepEqual(await run('upload-status'),[]);
  }
  assert.equal(attempts,0);
  const queued=await run('attachment-add',args);
  assert(attempts>0&&count()>1);
  const pending=[{id:doc,attachment:queued,state:'pending'}];
  assert.deepEqual(await run('upload-status'),pending);
  assert(BigInt((await run('profile-status')).unsent)>0n);
  const retained=count();
  const part=db.prepare('SELECT blob,body FROM outgoing WHERE part=0').get();
  assert(!Buffer.from(part.body).includes(Buffer.alloc(256,77)));
  db.exec('UPDATE outgoing SET body=zeroblob(length(body)) WHERE part=0');
  current=online;
  await run('sync',{},'E_MEDIA');
  assert.deepEqual(await run('upload-status'),pending);
  db.prepare('UPDATE outgoing SET body=? WHERE blob=? AND part=0').run(part.body,part.blob);
  current=async()=>{throw Error('offline');};
  disk('cache',7,'0/0',Uint8Array.of(9));
  await run('media-cache',{bytes:'0'});
  await run('lock');
  await run('unlock',{password});
  assert.equal(count(),retained);
  assert.deepEqual(await run('upload-status'),pending);
  const local=[];
  await run('attachment-get',{id:doc,attachment:queued,output:new WritableStream({write:b=>local.push(b)})});
  assert.deepEqual(Buffer.concat(local),Buffer.from(await largeFile.arrayBuffer()));
  await run('sync',{},'E_SYNC_NETWORK');
  let committed=false;
  current=async(...args)=>{
    const res=await online(...args);
    if(args[1].endsWith('/commit')){committed=true;throw Error('lost reply');}
    return res;
  };
  await run('sync',{},'E_SYNC_NETWORK');
  assert(committed);
  assert.deepEqual(await run('upload-status'),pending);
  current=async(...args)=>{
    const res=await online(...args);
    if(args[1].endsWith('/commit'))db.exec("CREATE TRIGGER broken_ack BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT,'quota'); END");
    return res;
  };
  await run('sync',{},'E_STORE');
  db.exec('DROP TRIGGER broken_ack');
  assert.deepEqual(await run('upload-status'),pending);
  current=online;
  await run('sync');
  assert.equal(count(),0);
  assert.deepEqual(await run('upload-status'),[]);
  console.log('PASS offline attachment, quota rollback, restart, orphan cleanup and lost acknowledgement');
  const output=()=>new WritableStream({write(){throw Error('unexpected write')}});
  await run('export-json',{output:output()},'E_CONFIRM_REQUIRED');
  await run('backup',{output:output(),code:'a'.repeat(64)},'E_RECOVERY_CODE');
  const [device] = await run('devices');
  assert(device.this);
  await run('revoke',{confirmed:true,id:device.id},'E_REVOKE_SELF');
  await run('rotate-key',{confirmed:true});
  const after = await run('add',{date:'2026-03-22',body});
  await run('sync');
  const other = join(temp,'other');
  cpSync(out,other,{recursive:true});
  const db2 = new DatabaseSync(':memory:');
  const joined = await (await import(join(other,'core.mjs'))).connect(adapter(db2),transport(second),bytes);
  const peer = async (op,args={})=>{
    const r=await joined.request({op,...args});
    schema.reply(op,r,args);
    assert(r.ok,op+' '+r.error?.code);
    return r.value;
  };
  await peer('join',{password,code});
  await peer('sync');
  assert.deepEqual((await peer('attachment-list',{id:doc})).map(x=>x.id),[queued]);
  assert((await peer('show',{id:after})).body===body);
  const readsBeforePreview=reads();
  const thumb=[];
  await peer('attachment-preview',{id,attachment:newest,output:new WritableStream({write:b=>thumb.push(...b)})});
  assert.deepEqual(thumb,preview);
  assert.equal(reads(),readsBeforePreview);
  const incoming=await peer('add',{date:'2026-03-21',body});
  await peer('sync');
  await run('sync');
  assert((await run('show',{id:incoming})).body===body);
  async function remote(action,q={}) {
    const {id}=q;
    const write=async()=>({id,revision:(await peer('show',{id})).revision});
    switch(action){
      case 'add':return peer('add',{...q,tags:q.tag?[q.tag]:[]});
      case 'read':return (await peer('show',{id})).body;
      case 'state':return peer('describe',{id});
      case 'children':return (await peer('calendar',{page:{parent:id}})).items;
      case 'search':return (await peer('search',q)).ids;
      case 'edit':return peer('edit-replace',{...await write(),patch:{find:q.find,replace:q.replace}});
      case 'forget':return peer('forget',await write());
      case 'date':return peer('edit-date',{...await write(),date:q.date});
      case 'reviews':return peer('sync-reviews');
      case 'resolve':return peer('resolve-sync-review',{...q,id:q.source,choice:'accept-remote'});
      case 'sync':return peer('sync');
      default:throw Error('fixture command');
    }
  }
  const root=await exchangeJournal(run,remote,{marker:'SecretField42',tag:'NewTag',day:'2031-07-19'},
    stage=>console.log('two WASM instances',stage.replace('CLI','peer').replace('browser','local')));
  await exchangeModules(run,peer,console.log);
  for(const op of ['backup','export-json']){
    const chunks=[];
    await run(op,{...(op==='backup'?{code}:{confirmed:true}),output:new WritableStream({write:b=>chunks.push(b)})});
    assert(chunks.length && chunks.every(b=>b.length<=65536));
    writeFileSync(join(temp,op),Buffer.concat(chunks));
  }
  const oracle=spawn('python3',['-IB','-c',`
import sys
from pathlib import Path
sys.path.insert(0, str(Path('tests/oracles').resolve()))
from check_backup_vectors import decrypt_cli_archive
from export_json_v1_oracle import read
root=Path(sys.argv[1])
assert decrypt_cli_archive(sys.stdin.buffer.read(),root/'backup')
read(root/'export-json')
`,temp],{stdio:['pipe','ignore','inherit']});
  oracle.stdin.end(code);
  assert.equal(await new Promise((ok,no)=>oracle.once('error',no).once('exit',ok)),0);
  if(process.env.WEB_VERIFY_CLI){
    const cli=spawn(process.env.WEB_VERIFY_CLI,['backup','verify',join(temp,'backup'),'--code-stdin'],
      {stdio:['pipe','ignore','inherit']});
    cli.stdin.end(code+'\n');
    assert.equal(await new Promise((ok,no)=>cli.once('error',no).once('exit',ok)),0);
    console.log('PASS native CLI backup verify');
  }
  console.log('PASS Python archive decryption and JSON export oracle');
  const otherId=(await run('devices')).find(d=>!d.this).id;
  // The device is revoked, but the new account key is not stored.
  const first=current;
  current=async(method,path,data)=>{
    if(method==='PUT'&&path==='/keys/v1/envelopes')throw Error('offline');
    return first(method,path,data);
  };
  await run('revoke',{confirmed:true,id:otherId},'E_SYNC_NETWORK');
  assert.equal((await joined.request({op:'sync'})).error?.code,'E_SYNC_DEVICE');
  db2.close();
  await run('lock');
  await run('unlock',{password});
  const blocked=async()=>{
    assert.equal((await run('profile-status')).rotationPending,true);
    await run('sync',{},'E_ROTATION_REQUIRED');
    await run('list',{},'E_ROTATION_REQUIRED');
  };
  await blocked();
  // The next login finds the device bound to the previous one.
  current=transport(renewal);
  await run('revoke',{confirmed:true,id:otherId},'E_SYNC_DEVICE');
  const takeover={origin:'https://reference.invalid'};
  await run('takeover',takeover,'E_SYNC_DEVICE');
  writeFileSync(revokeFile,token,{mode:0o600});
  const now=Date.now;
  Date.now=()=>1767225600000; // MemoryServer clock
  try {
    current=transport(foreign);
    await run('takeover',takeover,'E_SYNC_ACCOUNT');
    current=transport(renewal);
    await run('takeover',{origin:'https://other.invalid'},'E_SYNC_PROTOCOL');
    db.exec("CREATE TRIGGER lost BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT,'failure'); END");
    await run('takeover',takeover,'E_STORE');
    db.exec('DROP TRIGGER lost');
    await run('takeover',takeover);
    await run('takeover',takeover);
  } finally {Date.now=now;}
  await blocked();
  await run('revoke',{confirmed:true,id:otherId});
  assert.equal((await run('profile-status')).rotationPending,false);
  await run('list');
  await run('sync');
  console.log('PASS takeover, active session refusal, wrong origin and local save retry');
  console.log('PASS a new login finishes an interrupted device removal');
  const privateDoc=await run('add',{date:'2026-03-24',body});
  const paths=[];
  const strangerTransport=transport(foreign);
  current=(method,path,data)=>{paths.push(method+' '+path);return strangerTransport(method,path,data);};
  for(const [op,args] of [['sync',{}],['devices',{}],['takeover',takeover],['rotate-key',{confirmed:true}],
    ['revoke',{confirmed:true,id:otherId}]])await run(op,args,'E_SYNC_ACCOUNT');
  await run('attachment-add',{id:privateDoc,revision:'1',file:new Blob(['private']),mime:'application/octet-stream'});
  assert.deepEqual([...new Set(paths)],['GET /keys/v1/enrollment']);
  // A renewal in the middle of a sync that answers with another login.
  let requests=0,switched=false;
  current=(method,path,data)=>{
    if(switched){paths.push(method+' '+path);return strangerTransport(method,path,data);}
    if(++requests===4){switched=true;paths.length=0;return [401,[]];}
    return transport(renewal)(method,path,data);
  };
  await run('sync',{},'E_SYNC_ACCOUNT');
  assert(switched);
  assert.deepEqual(paths,['GET /keys/v1/enrollment']);
  current=transport(renewal);
  await run('sync');
  assert.equal((await run('profile-status')).unsent,'0');
  // The other account is still empty: a new profile can be made in it.
  const strangerOut=join(temp,'stranger');
  cpSync(out,strangerOut,{recursive:true});
  const strangerDB=new DatabaseSync(':memory:');
  try{
    const core=await (await import(join(strangerOut,'core.mjs'))).connect(adapter(strangerDB),strangerTransport,bytes);
    const ask=async(op,args={})=>{const r=await core.request({op,...args});assert(r.ok,op+' '+r.error?.code);return r.value;};
    const made=await ask('create',{password});
    await ask('confirm',{code:made.code});
    await ask('sync');
    assert.equal((await ask('devices')).length,1);
    assert.deepEqual(await ask('list'),[]);
  }finally{strangerDB.close();}
  console.log('PASS a session of another account sends and registers nothing');
  const freshTag=await run('tag-create',{name:'AnotherTag'});
  const revision=(await run('show',{id})).revision;
  await run('set-tag',{id,revision:'0',tag:freshTag.id,present:true},'E_STALE_REVISION');
  await run('set-tag',{id,revision,tag:freshTag.id,present:true});
  assert((await run('search',{query:'tag:AnotherTag'})).ids.includes(id));
  await run('sync');
  async function exported(call){
    const chunks=[];
    await call('export-json',{confirmed:true,output:new WritableStream({write:b=>chunks.push(b)})});
    return content(Buffer.concat(chunks));
  }
  const originalExport=await exported(run);
  const original=await snapshot(run);
  const fresh=join(temp,'fresh');
  cpSync(out,fresh,{recursive:true});
  const restoredDB=new DatabaseSync(':memory:');
  try {
    const restored=await (await import(join(fresh,'core.mjs'))).connect(adapter(restoredDB),transport(third),bytes);
    const read=async(op,args={})=>{
      const r=await restored.request({op,...args});
      schema.reply(op,r,args);
      assert(r.ok,op+' '+r.error?.code);
      return r.value;
    };
    await recoverJournal(read,{password,code,original,tag:'NewTag',root},name=>console.log('recovery',name));
    assert(await exported(read)===originalExport);
    const restoredId=(await read('devices')).find(d=>d.this).id;
    await run('revoke',{confirmed:true,id:restoredId});
    assert.equal((await restored.request({op:'sync'})).error?.code,'E_SYNC_DEVICE');
    await run('sync');
    console.log('PASS uninterrupted device removal');
  } finally { restoredDB.close(); }
  await extraCommands(run,date);
  schema.complete();
  console.log('PASS all Worker operation results');
  for(const secret of [body,password,updated,code,'Синьо']) {
    assert(!trace.includes(JSON.stringify(Array.from(Buffer.from(secret))).slice(1,-1)));
    for(const {body:bytes} of [...db.prepare('select body from records union all select body from profile').all(),...media.prepare('select body from chunks union all select body from stage').all()])
      assert(!Buffer.from(bytes).includes(secret));
  }
  console.log('PASS binding, SQLite, sync, lock and credential canaries');
  }
  }
} finally {media.close();db.close();server.stdin.end();server.kill();rmSync(temp,{recursive:true,force:true});}

// Exercise the deletion guard and a successful API call which left stale data.
for(const [entries,retained,expected] of [
  [['unrelated'],false,'unexpected layout'],
  [['privatale-v1'],true,'files remain'],
  [['privatale-v1'],false,'empty'],
]){
  const storage={getDirectory:async()=>({
    keys:()=>entries.values(),
    removeEntry:async(name,options)=>{
      assert.equal(name,'privatale-v1');
      assert.equal(options.recursive,true);
      if(!retained)entries.length=0;
    }
  })};
  const locks={request:async(name,options,fn)=>{
    assert.equal(name,'privatale-journal-v1');
    return fn();
  }};
  assert.equal(await evictJournal(storage,locks),expected);
}
console.log('PASS eviction guard and stale storage detection');
