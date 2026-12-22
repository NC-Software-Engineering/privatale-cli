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
import {exchangeJournal,snapshot,recoverJournal,evictJournal} from './journal-check.mjs';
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
  assert.equal(core.coreApiVersion,1);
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
    for(const {body:bytes} of db.prepare('select body from records union all select body from profile').all())
      assert(!Buffer.from(bytes).includes(secret));
  }
  console.log('PASS binding, SQLite, sync, lock and credential canaries');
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
