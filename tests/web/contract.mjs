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
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';

// Optional local TypeScript installation. Check real synthetic replies in
// memory only. Diagnostics must never print request or response values.
function typecheck(declarations,cases){
  if(!process.env.WEB_TYPESCRIPT)return;
  const ts=createRequire(import.meta.url)(process.env.WEB_TYPESCRIPT);
  const options={strict:true,noEmit:true,skipLibCheck:true,target:ts.ScriptTarget.ESNext,types:[]};
  const host=ts.createCompilerHost(options);
  const read=host.readFile;
  const name='/worker-contract.mts';
  const lines=declarations.replaceAll('export function','export declare function').split('\n');
  const ops=new Map();
  for(const [op,{args,result}] of cases){
    const fields=Object.entries(args).filter(([k,v])=>v!==undefined &&
      !(op==='takeover'&&k==='origin') && !(op==='attachment-add'&&k==='preview'));
    const request=fields.map(([k,v])=>JSON.stringify(k)+':'+(k==='file'?'new Blob()':
      k==='output'?'new WritableStream<Uint8Array>()':JSON.stringify(v))).join(',');
    ops.set(lines.length,op+' input');
    lines.push('({'+request+'} satisfies Inputs["'+op+'"]);');
    ops.set(lines.length,op+' result');
    lines.push('('+JSON.stringify(result)+' satisfies Reply<Results["'+op+'"]>);');
  }
  host.readFile=file=>file===name?lines.join('\n'):read(file);
  const program=ts.createProgram([name],options,host);
  const errors=ts.getPreEmitDiagnostics(program).map(d=>{
    const line=d.file?.getLineAndCharacterOfPosition(d.start??0).line;
    return [ops.get(line)??line,d.code];
  });
  assert.deepEqual(errors,[]);
  console.log('PASS TypeScript inputs and replies',cases.size);
}

const shapes={
  true:v=>v===true,
  string:v=>typeof v==='string',
  'string[]':v=>Array.isArray(v)&&v.every(shapes.string),
  '"uninitialized" | "locked" | "unlocked"':v=>['uninitialized','locked','unlocked'].includes(v),
  Text:v=>shapes.string(v.body)&&decimal(v.revision),
  Tree:v=>Array.isArray(v.nodes)&&v.roots.every(Number.isInteger),
  Contact:v=>id(v)&&bool(v.deleted)&&bool(v.needsReview),
  Finance:v=>write(v)&&shapes.string(v.date)&&bool(v.needsReview)&&Array.isArray(v.heads)&&shapes.string(v.agreedVersion)&&!!v.header,
  Tag:v=>id(v)&&shapes.string(v.status)&&nullable(v.name)&&(!('aliasOf' in v)||nullable(v.aliasOf)),
  'Row[]':v=>Array.isArray(v)&&v.every(row),
  'Device[]':v=>Array.isArray(v)&&v.every(d=>id(d)&&bool(d.this)&&bool(d.stale)&&shapes.string(d.status)&&shapes.string(d.lastSeenAt)),
  'Review[]':v=>Array.isArray(v)&&v.every(r=>decimal(r.revision)&&decimal(r.sequence)&&bool(r.purge)&&shapes.string(r.source)),
  'Array<Row & {createdAt:Decimal,excerpt:string|null,tags:Array<Id & {name:string|null}>}>':
    v=>v.every(r=>row(r)&&decimal(r.createdAt)&&nullable(r.excerpt)&&r.tags.every(t=>id(t)&&nullable(t.name))),
  'Row & {text:string}':v=>row(v)&&shapes.string(v.text),
  '{code:string}':v=>shapes.string(v.code),
  '{ids:string[]}':v=>shapes['string[]'](v.ids),
  '{copy:string|null,followersDeferred:boolean}':v=>nullable(v.copy)&&bool(v.followersDeferred),
  'Id & {purged:true}':v=>id(v)&&v.purged===true,
  '{confirmed:boolean,rotationPending:boolean,formatChecked:boolean,quarantined:Decimal,unsent:Decimal}':
    v=>bool(v.confirmed)&&bool(v.rotationPending)&&bool(v.formatChecked)&&decimal(v.quarantined)&&decimal(v.unsent),
  "Array<Id & {attachment:string,state:'pending'}>":v=>v.every(f=>id(f)&&shapes.string(f.attachment)&&f.state==='pending'),
  'Array<Id & {mime:string,size:Decimal,name:string|null,caption:string,preview:boolean}>':
    v=>v.every(f=>id(f)&&shapes.string(f.mime)&&decimal(f.size)&&nullable(f.name)&&shapes.string(f.caption)&&bool(f.preview)),
  '{account:string,currency:string,scale:Decimal,balance?:string,hiddenSensitive?:Decimal}':
    v=>shapes.string(v.account)&&shapes.string(v.currency)&&decimal(v.scale)&&(v.balance===undefined||shapes.string(v.balance)),
  '{journal:Sync,tags:Sync,contacts:Sync,finance:Sync}':v=>['journal','tags','contacts','finance'].every(k=>
    bool(v[k].needsReview)&&bool(v[k].pendingDependencies)&&
    'pushed duplicates rejected held mediaHeld forgets forgetsWaiting received applied quarantined parked resets compacted purged mediaUploaded mediaReleased notices cursor'.split(' ').every(n=>decimal(v[k][n])))
};
const nullable=v=>v===null||shapes.string(v);
const decimal=v=>shapes.string(v)&&/^-?\d+$/.test(v);
const bool=v=>typeof v==='boolean';
const id=v=>shapes.string(v.id);
const write=v=>id(v)&&decimal(v.revision);
const row=v=>write(v)&&bool(v.deleted)&&bool(v.needsReview)&&shapes.string(v.date);
const page=test=>v=>nullable(v.nextCursor)&&Array.isArray(v.items)&&v.items.every(test);
shapes['Page<Tag>']=page(shapes.Tag);
shapes['Page<Row>']=shapes['Page<Row & Record<string,unknown>>']=page(row);

export function contract(source){
  const block=source.split('export interface Results {')[1].split('\n}')[0];
  const checks=new Map(),seen=new Map();
  for(const [,op,type] of block.matchAll(/^  '([a-z-]+)': (.+)$/gm)){
    assert.equal(typeof shapes[type],'function',op);
    checks.set(op,shapes[type]);
  }
  return {
    reply(op,r,args){
      assert.deepEqual(Object.keys(r).sort(),r.ok?['events','ok','value']:['error','events','ok']);
      if(!r.ok){
        assert.match(r.error.code,/^E_[A-Z0-9_]+$/);
        assert.deepEqual(Object.keys(r.error),['code']);
        return;
      }
      assert(checks.get(op)(r.value),'Unexpected result for '+op);
      if(!seen.has(op))seen.set(op,{args,result:r});
    },
    complete(){assert.deepEqual([...checks.keys()].filter(op=>!seen.has(op)),[]);typecheck(source,seen);}
  };
}

export async function extraCommands(run,date){
  await run('list');
  await run('finance-account',{date,name:'Nested',currency:'EUR',scale:2,tag:'NestedFinance'});
  const a=await run('contact-create',{date,name:'Alice'});
  const b=await run('contact-create',{date,name:'Ben'});
  for(const op of ['contact-link','contact-unlink'])await run(op,{id:a.id,target:b.id});
  await run('contact-delete',{id:a.id});
  const parent=await run('tag-create',{name:'ParentTag'});
  const {id}=await run('tag-create',{name:'NestedTag'});
  await run('tag-rename',{id,name:'ChildTag'});
  await run('tag-move',{id,parent:parent.id});
  await run('tags',{limit:2});
  const unknown=await run('tag-delete',{id});
  assert.equal(unknown.status,'unknown');
  assert(!('aliasOf' in unknown));
  await run('tag-purge',{id,confirmed:true});
  const root=await run('add',{date,body:'parent'});
  for(const op of ['purge','purge-discard-unapplied']){
    const id=await run('add',{date,body:'child'});
    await run('begin-edit',{id});
    await run('move',{id,parent:root,revision:'1'});
    await run('remove',{id,revision:'2'});
    await run(op,{id,revision:'3'});
  }
}
