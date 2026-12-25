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
import test from 'node:test';
import {createContext,runInContext} from 'node:vm';
import {browserBatch} from './scale.mjs';
import {Driver} from './webdriver.mjs';

const auth={password:'synthetic',code:'fixture',bearer:'test'};
const tick=()=>new Promise(resolve=>setImmediate(resolve));

function page(request){
  const context=createContext({journal:{request},performance});
  return script=>runInContext(script,context);
}

test('recovered profile resumes at 10001, polls never repeat a write',async()=>{
  let next=10001, syncs=0;
  const evaluate=page(async(command,bearer)=>{
    assert.equal(bearer,auth.bearer);
    if(command.op==='add'){
      assert(command.body.startsWith('ScaleToken'+next+' '));
      next++;
    }else{
      assert.equal(command.op,'sync');
      syncs++;
    }
    return {ok:true};
  });
  for(const start of [10000,10256]){
    const job=await browserBatch(evaluate,start,start+256,true,auth,{wait:tick});
    assert.equal(job.state,'done');
  }
  assert.equal(next,10513);
  assert.equal(syncs,4);
});

test('fresh stress case starts at one and measures the last record exactly once',async()=>{
  let count=0;
  const evaluate=page(async({op,body,query})=>{
    if(op==='add'){
      assert(body.startsWith('ScaleToken'+(++count)+' '));
      return {ok:true,value:'id'+count};
    }
    if(op==='search'){
      const ids=query==='ScaleToken50000'?['id50000']:Array.from({length:100},(_,i)=>'id'+(i+1));
      return {ok:true,value:{ids}};
    }
    assert(['sync','lock','unlock'].includes(op));
    return {ok:true};
  });
  let start=0;
  while(50000-start>256){
    await browserBatch(evaluate,start,start+256,true,auth,{wait:tick});
    start+=256;
  }
  const result=await browserBatch(evaluate,start,50000,false,auth,{wait:tick});
  assert.equal(result.state,'done');
  assert.equal(result.id,'id50000');
  assert.equal(count,50000);
  assert.equal(result.rows.filter(row=>row.operation==='add').length,1);
});

test('stalled batch reports the last operation and stops without replay',async()=>{
  let now=0,calls=0;
  const evaluate=page(()=>{calls++;return new Promise(()=>{});});
  await assert.rejects(browserBatch(evaluate,10000,10256,true,auth,{
    now:()=>now,wait:async()=>{now+=61000;},log:()=>{}
  }),/batch stalled 10001 add/);
  assert.equal(calls,1);
});

test('safe error codes only, page loss is distinct from a slow job',async()=>{
  for(const code of ['E_STORE','private payload']){
    const evaluate=page(async()=>({ok:false,error:{code}}));
    await assert.rejects(browserBatch(evaluate,0,1,true,auth,{wait:tick}),
      {message:'batch failed 1 add '+(code==='E_STORE'?code:'check')});
  }
  let n=0;
  await assert.rejects(browserBatch(()=>++n===1||null,0,1,true,auth,{wait:tick}),/batch page lost/);
});

test('driver cleanup has a separate short deadline and is idempotent',async()=>{
  const driver=new Driver();
  let calls=0;
  driver.call=async(method,suffix,args,ms)=>{
    calls++;
    assert.equal(method,'DELETE');
    assert.equal(suffix,'');
    assert.equal(ms,10000);
  };
  await Promise.all([driver.close(),driver.close()]);
  assert.equal(calls,1);
});
