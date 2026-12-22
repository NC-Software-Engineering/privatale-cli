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
import {exchangeJournal,exchangeModules,snapshot,recoverJournal,evictJournal} from './journal-check.mjs';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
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
const server = spawn(process.argv[3],[join(temp,'token'),join(temp,'second'),join(temp,'third')],{stdio:['pipe','pipe','inherit']});
const lines = createInterface({input:server.stdout})[Symbol.asyncIterator]();
const db = new DatabaseSync(':memory:');
const adapter = db => storage({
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
const password='Only for synthetic tests 2026!';
let trace='';
try {
  const transport = token => async(method,path,body)=>{
    trace+=JSON.stringify([method,path,body]);
    server.stdin.write(JSON.stringify([method,path,token,body??[]])+'\n');
    return JSON.parse((await lines.next()).value);
  };
  const bytes = readFileSync(join(out,'privatale_wasm_bg.wasm'));
  const core = await connect(adapter(db),transport(token),bytes);
  assert.equal(core.coreApiVersion,4);
  async function run(op,args={},error) {
    const response=await core.request({op,...args});
    if (error) {
      assert(!response.ok && response.error.code===error,op+' '+response.error?.code);
      assert.deepEqual(Object.keys(response.error),['code']);
    } else assert(response.ok,op+' '+response.error?.code);
    return response.value;
  }
  await run('list',{},'E_LOCKED');
  const {code}=await run('create',{password});
  await run('confirm',{code:'a'.repeat(64)},'E_RECOVERY_CODE');
  await run('confirm',{code});
  if(process.argv[4]==='--fields'){
    const date='2026-03-21';
    const name='SyntheticSecret8242';
    const amount='79138.24';
    const person=await run('contact-create',{date,name});
    const account=await run('finance-account',{date,name,currency:'EUR',scale:2});
    const income=await run('finance-posting',{date,credit:account.id,amount});
    const contains=(v,x)=>JSON.stringify(v).includes(x);
    assert(!contains(person,name)&&!contains(account,name)&&!contains(income,amount));
    for(const [op,id,secret] of [
      ['contact-show',person.id,name],['contact-list',person.id,name],
      ['finance-show',account.id,name],['finance-list',account.id,name],
      ['finance-show',income.id,amount],['finance-balance',account.id,amount]]){
      for(const showSensitive of [undefined,false,'true',true]){
        const view=await run(op,{id,showSensitive});
        assert.equal(contains(view,secret),showSensitive===true,op);
      }
    }
    for(const includeSensitive of [false,true]){
      const chunks=[];
      await run('export-json',{confirmed:true,includeSensitive,output:new WritableStream({write:b=>chunks.push(b)})});
      const data=await new Blob(chunks).text();
      for(const secret of [name,amount])assert.equal(data.includes(secret),includeSensitive);
    }
    console.log('PASS sensitive Worker fields, balances and export');
  } else {
  const tree=await run('markdown',{body:'42. item'});
  assert.equal(tree.nodes[tree.roots[0]].node.open.list,'42');
  const body='BrowserCanary537b лято';
  const id=await run('add',{date:'2026-03-20',body,tags:['Синьо']});
  assert.equal((await run('show',{id})).revision,'1');
  assert.deepEqual((await run('search',{query:'tag:Синьо лят*'})).ids,[id]);
  await run('edit',{id,revision:'2',body},'E_STALE_REVISION');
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
  const another=await run('attachment-add',{id,revision:'4',file,mime:'application/octet-stream'});
  await download(another);
  const before=reads();
  await download(aid);
  assert(reads()>before);
  await run('sync');
  const budget=2*db.prepare('SELECT length(body) AS n FROM chunks').get().n;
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
    assert(r.ok,op+' '+r.error?.code);
    return r.value;
  };
  await peer('join',{password,code});
  await peer('sync');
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
    await run(op,{code,confirmed:true,output:new WritableStream({write:b=>chunks.push(b)})});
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
  await run('revoke',{confirmed:true,id:otherId});
  assert(!(await joined.request({op:'sync'})).ok);
  db2.close();
  await run('lock');
  await run('unlock',{password});
  await run('sync');
  const original=await snapshot(run);
  const fresh=join(temp,'fresh');
  cpSync(out,fresh,{recursive:true});
  const restoredDB=new DatabaseSync(':memory:');
  try {
    const restored=await (await import(join(fresh,'core.mjs'))).connect(adapter(restoredDB),transport(third),bytes);
    await recoverJournal(async(op,args={})=>{
      const r=await restored.request({op,...args});
      assert(r.ok,op+' '+r.error?.code);
      return r.value;
    },{password,code,original,tag:'NewTag',root},name=>console.log('recovery',name));
  } finally { restoredDB.close(); }
  for(const secret of [body,password,code,'Синьо']) {
    assert(!trace.includes(JSON.stringify(Array.from(Buffer.from(secret))).slice(1,-1)));
    for(const {body:bytes} of db.prepare('select body from records union all select body from profile union all select body from chunks union all select body from stage').all())
      assert(!Buffer.from(bytes).includes(secret));
  }
  console.log('PASS binding, SQLite, sync, lock and credential canaries');
  }
} finally {db.close();server.stdin.end();server.kill();rmSync(temp,{recursive:true,force:true});}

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
