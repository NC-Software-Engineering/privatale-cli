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
// The page, its Worker and the native peer use a single synthetic account.
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {createServer} from 'node:http';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {once} from 'node:events';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {Chrome} from './chrome.mjs';

const target=resolve(process.env.CARGO_TARGET_DIR||'target');
const folder=join(target,'worker');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function check(value) { if (!value) throw new Error('fixture assertion'); }
async function build(...args) {
  const cmd=spawn(args[0],args.slice(1),{stdio:'inherit'});
  check((await once(cmd,'exit'))[0]===0);
}
// Use the same comparison after reopening a local store and joining a fresh one.
// Never include records, queries, credentials or response payloads in diagnostics.
export async function snapshot(run) {
  const rows=[];
  for(const filter of [{},{undated:true}]) {
    let cursor;
    do {
      const result=await run('calendar',{page:{...filter,cursor}});
      for(const row of result.items) {
        const {id,date}=row;
        const detail=await run('describe',{id});
        const media=(await run('attachment-list',{id})).map(m=>
          [m.id,m.name,m.mime,m.size,m.caption,m.preview]).sort();
        rows.push([id,date,(await run('show',{id})).body,detail.parent,detail.deleted,
          detail.copyOf,detail.needsReview,media]);
      }
      cursor=result.nextCursor;
    } while(cursor);
  }
  check(rows.length>0);
  return JSON.stringify(rows.sort(([a],[b])=>a<b?-1:a>b?1:0));
}

export async function recoverJournal(run,{password,code,original,tag,root},stage) {
  stage('empty profile before join');
  check(await run('status')==='uninitialized');
  stage('join with recovery code');
  await run('join',{password,code});
  stage('restore journal and tags');
  const summary=await run('sync');
  for(const stream of ['journal','tags']) {
    stage('recovery queue '+stream);
    const result=summary[stream];
    check(result.parked==='0' && result.quarantined==='0' && !result.pendingDependencies);
  }
  stage('restored journal content, hierarchy and attachment metadata');
  check(await snapshot(run)===original);
  stage('restored tag lookup');
  check((await run('search',{query:'tag:'+tag})).ids.includes(root));
}

// Evaluated only on the fixture's ephemeral loopback origin. The previous
// Worker must release its lock before the test touches any OPFS files.
export async function evictJournal(storage,locks) {
  return locks.request('privatale-journal-v1',{signal:AbortSignal.timeout(10000)},async()=>{
    const root=await storage.getDirectory();
    const names=[];
    for await(const name of root.keys()) names.push(name);
    if(names.length!==1 || names[0]!=='privatale-v1') return 'unexpected layout';
    await root.removeEntry('privatale-v1',{recursive:true});
    for await(const _ of (await storage.getDirectory()).keys()) return 'files remain';
    return 'empty';
  });
}

export async function journalCheck() {
  let phase='build', chrome, peer, server, profile;
  const stage=name=>{phase=name;console.log('CHECK',name);};
  const timeout=setTimeout(()=>{console.error('FAIL timeout',phase);peer?.kill();void chrome?.close();},900000);
  try {
    const custom=process.env.PRIVATALE_WEB_PEER;
    if(!custom) {
      await build('bash','scripts/build-worker.sh','--test');
      await build('cargo','build','--offline','--locked','--release','-p','privatale-cli','--bin','privatale');
    }
    phase='peer';
    peer=custom ? spawn('bash',[custom],{stdio:['pipe','pipe','inherit']}) :
      spawn('python3',['-I','scripts/check-b32-host.py',join(target,'release/privatale'),
        join(target,'release/examples/b32-memory-server'),'--web-peer'],{stdio:['pipe','pipe','inherit']});
    const lines=createInterface({input:peer.stdout})[Symbol.asyncIterator]();
    check(JSON.parse((await lines.next()).value).ready);
    let tail=Promise.resolve();
    function native(action,args={}) {
      tail=tail.then(async()=>{
        peer.stdin.write(JSON.stringify({action,...args})+'\n');
        return JSON.parse((await lines.next()).value);
      });
      return tail;
    }
    const password=randomBytes(20).toString('hex')+'p!';
    const marker='Kite'+randomBytes(12).toString('hex');
    const tag='Tag'+randomBytes(12).toString('hex');
    const day='2031-07-19';
    const secrets=[marker,password,tag,day,'Web Example','Native Example','Web Wallet','Native Wallet','2031-07-18'];
    const slots=new Map([['Bearer '+randomBytes(24).toString('hex'),'a'],['Bearer '+randomBytes(24).toString('hex'),'c']]);
    let bearer=[...slots.keys()][0].slice(7);
    phase='loopback';
    let url,fallback=false,engineLoaded=false,exposed=false,requests=0;
    const assets=new Set(['preview.mjs','engine.mjs','bridge.mjs','client.mjs','core.mjs','worker.mjs','host.mjs','storage.mjs',
      'privatale_wasm.js','privatale_wasm_bg.wasm','sqlite/index.mjs','sqlite/sqlite3.wasm','sqlite/sqlite3-opfs-async-proxy.js']);
    server=createServer(async(req,res)=>{
      try {
        check(req.headers.host===new URL(url).host);
        res.setHeader('Cross-Origin-Opener-Policy','same-origin');
        res.setHeader('Cross-Origin-Embedder-Policy','require-corp');
        res.setHeader('Cache-Control','no-store');
        res.setHeader('Content-Security-Policy',"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; worker-src 'self'; connect-src 'self'");
        if(req.url==='/') {
          res.setHeader('Content-Type','text/html');
          return res.end('<!doctype html><meta charset=utf-8><title>Journal test</title>');
        }
        const file=req.url.slice(1).split('?')[0];
        if(assets.has(file)) {
          res.setHeader('Content-Type',file.endsWith('.wasm')?'application/wasm':'text/javascript');
          const asset=await readFile(join(folder,file));
          if(fallback && ['worker.mjs','host.mjs','engine.mjs'].includes(file)){
            if(file==='engine.mjs')engineLoaded=true;
            return res.end('WebAssembly.Suspending=WebAssembly.promising=undefined;\n'+asset.toString());
          }
          if(file==='storage.mjs'){
            // Test server only. Stop after the writes and generation change,
            // just before SQLite COMMIT, without yielding from the transaction.
            const marker="      db.exec('COMMIT');\n      tx=undefined;";
            check(asset.toString().includes(marker));
            return res.end(asset.toString().replace(marker,`
              if(self.location.search==='?interrupt' && self.interrupt && tx.write && stream==='journal'){
                self.postMessage({type:'beforeCommit'});
                const deadline=Date.now()+15000;
                while(Date.now()<deadline){}
                throw Error('test timeout');
              }
            `+marker));
          }
          if(file==='worker.mjs' && req.url.endsWith('?interrupt')){
            return res.end(asset.toString()+`
              self.addEventListener('message',e=>{
                if(e.data.command?.op==='add')self.interrupt=true;
              });
            `);
          }
          return res.end(asset);
        }
        const slot=slots.get(req.headers.authorization);
        if(!slot) {res.writeHead(404);return res.end();}
        const chunks=[];
        for await(const part of req) chunks.push(part);
        const body=Buffer.concat(chunks);
        const [status,data]=await native('relay',{method:req.method,path:req.url,slot,body:Array.from(body)});
        const reply=Buffer.from(data);
        requests++;
        if(secrets.some(x=>body.includes(x)||reply.includes(x)||req.url.includes(x))) exposed=true;
        res.writeHead(status,{'Content-Type':'application/json'});
        res.end(reply);
      }catch{res.writeHead(500);res.end();}
    });
    server.listen(0,'127.0.0.1');
    await once(server,'listening');
    url='http://127.0.0.1:'+server.address().port;
    phase='browser';
    profile=await mkdtemp(join(tmpdir(),'journal-browser-'));
    chrome=await Chrome.launch(profile);
    console.log('Browser',chrome.version);
    let page=await chrome.page(url);
    const open=tab=>chrome.evaluate(tab,`import('/client.mjs').then(async m=>{
      try { globalThis.journal=await m.openJournal(); return journal.coreApiVersion; }
      catch(e){ return e.code; }
    })`);
    async function start(){
      for(let i=0;i<40;i++){
        const result=await open(page);
        if(result===6)return;
        if(result!=='E_OTHER_TAB')throw new Error('Worker initialization '+result);
        await sleep(100);
      }
      throw new Error('Worker lock');
    }
    async function run(op,args={},expected) {
      const result=await chrome.evaluate(page,'journal.request('+JSON.stringify({op,...args})+','+JSON.stringify(bearer)+')');
      if(expected){check(!result.ok&&result.error.code===expected);return;}
      if(!result.ok){console.error('Rejected operation',op,result.error.code);check(false);}
      return result.value;
    }
    await start();
    phase='tab lock';
    const second=await chrome.page(url);
    check(await open(second)==='E_OTHER_TAB');
    await chrome.closePage(second);
    stage('create profile');
    const {code}=await run('create',{password});
    secrets.push(code);
    stage('confirm recovery code');
    await run('confirm',{code});
    stage('CLI join');
    await native('join',{code,markers:secrets});
    const root=await exchangeJournal(run,native,{marker,day,tag},stage);
    stage('offline browser attachment and restart');
    const revision=(await run('show',{id:root})).revision;
    const upload=await chrome.evaluate(page,`journal.request({op:'attachment-add',id:${JSON.stringify(root)},
      revision:${JSON.stringify(revision)},mime:'application/octet-stream',
      file:new Blob([${JSON.stringify(marker)}.repeat(5000)])})`);
    check(upload.ok);
    await run('lock');
    await run('list',{},'E_LOCKED');
    await run('unlock',{password});
    const pending=await run('upload-status');
    check(pending.length===1 && pending[0].attachment===upload.value && pending[0].id===root);
    stage('browser attachment upload');
    await run('sync');
    check((await run('upload-status')).length===0);
    await native('sync');
    stage('CLI attachment read and upload');
    const attachment=await native('media',{id:root,attachment:upload.value});
    await run('sync');
    stage('browser attachment download');
    check(await chrome.evaluate(page,`(async()=>{
      const chunks=[];
      const {promise,resolve}=Promise.withResolvers();
      const output=new WritableStream({write:b=>chunks.push(b),close:()=>resolve(true),abort:()=>resolve(false)});
      const reply=await journal.request({op:'attachment-get',id:${JSON.stringify(root)},
        attachment:${JSON.stringify(attachment)},output},${JSON.stringify(bearer)});
      return reply.ok && await promise && await new Blob(chunks).text()===${JSON.stringify(marker)}.repeat(4000);
    })()`));
    stage('CLI file without embedded preview');
    check(await chrome.evaluate(page,`(async()=>{
      let written=false;
      const output=new WritableStream({write(){written=true}});
      const reply=await journal.request({op:'attachment-preview',id:${JSON.stringify(root)},
        attachment:${JSON.stringify(attachment)},output},${JSON.stringify(bearer)});
      return !reply.ok && reply.error.code==='E_NOT_FOUND' && !written;
    })()`));
    stage('image preview in encrypted record');
    const picture=await chrome.evaluate(page,`(async()=>{
      const id=${JSON.stringify(root)}, token=${JSON.stringify(bearer)};
      const revision=(await journal.request({op:'show',id},token)).value.revision;
      const canvas=new OffscreenCanvas(48,24);
      canvas.getContext('2d').fillRect(5,5,20,10);
      const file=await canvas.convertToBlob({type:'image/png'});
      const added=await journal.request({op:'attachment-add',id,revision,file,mime:file.type},token);
      if(!added.ok)return false;
      const chunks=[];
      const {promise,resolve}=Promise.withResolvers();
      const output=new WritableStream({write:b=>chunks.push(b),close:()=>resolve(true),abort:()=>resolve(false)});
      const reply=await journal.request({op:'attachment-preview',id,attachment:added.value,output},token);
      if(!reply.ok || !await promise)return false;
      const thumb=await createImageBitmap(new Blob(chunks,{type:'image/jpeg'}));
      const valid=thumb.width===160 && thumb.height===80;
      thumb.close();
      return valid;
    })()`);
    check(picture);
    await run('sync');await native('sync');
    await native('enable-modules');
    // The CLI synchronizes the whole profile through its own command.
    const modulePeer=(op,args)=>op==='sync' ? native('sync') : native('module',{op,...args});
    await exchangeModules(run,modulePeer,stage);
    stage('CLI backup verify, Python decryptor and export oracle');
    const capture=op=>chrome.evaluate(page,`(async()=>{
      const chunks=[];
      const {promise,resolve}=Promise.withResolvers();
      const output=new WritableStream({write:b=>chunks.push(b),close:()=>resolve(true),abort:()=>resolve(false)});
      const reply=await journal.request({op:${JSON.stringify(op)},code:${JSON.stringify(code)},
        confirmed:true,output},${JSON.stringify(bearer)});
      return reply.ok && await promise && Array.from(new Uint8Array(await new Blob(chunks).arrayBuffer()));
    })()`);
    const backup=await capture('backup'), exported=await capture('export-json');
    check(backup && exported && await native('archives',{backup,export:exported,code}));
    stage('traffic before reload');
    check(requests>0&&!exposed);
    check(await native('verify'));
    stage('offline reload');
    const original=await snapshot(run), before=requests;
    const pendingBefore=(await run('profile-status')).unsent;
    await chrome.closePage(page);
    stage('terminate OPFS Worker before commit');
    page=await chrome.page(url);
    check(await chrome.evaluate(page,`(async()=>{
      await navigator.locks.request('privatale-journal-v1',()=>{});
      return new Promise(resolve=>{
        const worker=new Worker('/worker.mjs?interrupt',{type:'module'});
        const timer=setTimeout(()=>finish(false),30000);
        function finish(ok){clearTimeout(timer);worker.terminate();resolve(ok);}
        worker.onerror=()=>finish(false);
        worker.onmessage=({data})=>{
          if(data.type==='ready')worker.postMessage({id:1,command:{op:'unlock',password:${JSON.stringify(password)}}});
          else if(data.type==='reply'&&data.id===1&&data.response.ok)
            worker.postMessage({id:2,command:{op:'add',date:'2026-03-20',body:'partial write'}});
          else finish(data.type==='beforeCommit');
        };
      });
    })()`));
    await start();
    await run('list',{},'E_LOCKED');
    await run('unlock',{password});
    stage('reopened IDs, dates and text');
    check(await snapshot(run)===original);
    check((await run('profile-status')).unsent===pendingBefore);
    stage('offline request count');
    check(requests===before);
    stage('isolated Worker without JSPI');
    await chrome.closePage(page);
    fallback=true;
    page=await chrome.page(url);
    await start();
    check(engineLoaded);
    await run('unlock',{password});
    check(await snapshot(run)===original);
    check(requests===before);
    await run('devices');
    await run('lock');
    fallback=false;
    stage('encrypted OPFS');
    await chrome.closePage(page);
    page=await chrome.page(url);
    check(await chrome.evaluate(page,`(async()=>{
      const secrets=${JSON.stringify(secrets)}.map(x=>new TextEncoder().encode(x));
      const root=await navigator.storage.getDirectory();
      let total=0;
      async function scan(dir){
        for await(const item of dir.values()){
          if(item.kind==='directory'){await scan(item);continue}
          const data=new Uint8Array(await (await item.getFile()).arrayBuffer());
          total+=data.length;
          for(const s of secrets) for(let i=data.indexOf(s[0]);i>=0;i=data.indexOf(s[0],i+1))
            if(s.every((c,j)=>data[i+j]===c))throw Error('canary');
        }
      }
      await scan(root);return total>4096;
    })()`));
    stage('remove isolated OPFS journal');
    const state=await chrome.evaluate(page,`(${evictJournal})(navigator.storage,navigator.locks)
      .catch(e=>['AbortError','TimeoutError','NoModificationAllowedError','NotFoundError','InvalidStateError']
        .includes(e.name)?e.name:'OPFS error')`);
    if(state!=='empty'){
      console.error('OPFS eviction failed',state);
      return 1;
    }
    await chrome.closePage(page);
    stage('verify empty OPFS in new tab');
    page=await chrome.page(url);
    check(await chrome.evaluate(page,`(async()=>{
      for await(const _ of (await navigator.storage.getDirectory()).keys())return false;
      return true;
    })()`));
    stage('open fresh Worker');
    await start();
    bearer=[...slots.keys()][1].slice(7);
    await recoverJournal(run,{password,code,original,tag,root},stage);
    stage('CLI traffic canaries');
    check(await native('verify'));
    stage('browser traffic canaries');
    check(requests>before&&!exposed);
    console.log('PASS browser and CLI, two-way reviews, search, OPFS, reload and recovery',chrome.version);
    return 0;
  } catch (e) {
    const reason=/^(Worker initialization E_[A-Z_]+|Worker lock|Browser exited|Browser command failed|Page expression failed|fixture assertion)$/.test(e?.message)
      ? e.message : 'fixture error';
    console.error('FAIL browser and CLI at',phase,reason);
    return 1;
  } finally {
    clearTimeout(timeout);
    if(chrome) await chrome.close();
    if(server) server.close();
    if(peer) peer.stdin.end();
    if(profile) await rm(profile,{recursive:true,force:true});
  }
}

export async function exchangeJournal(run,native,{marker,day,tag},stage){
    stage('initial journal writes');
    const root=await run('add',{date:day,body:marker+' first last',tags:[tag]});
    const child=await run('add',{date:day,parent:root,body:'web child'});
    stage('initial sync');
    await run('sync');await native('sync');
    stage('browser to CLI, root text');
    check(await native('read',{id:root})===marker+' first last');
    stage('browser to CLI, child and date');
    check((await native('children',{id:root})).some(r=>r.id===child&&r.date===day));
    stage('browser to CLI, tag lookup');
    check((await native('search',{query:'tag:'+tag})).includes(root));
    stage('CLI to browser');
    const cliRoot=await native('add',{date:day,body:'native root',tag:'NativeTag'});
    const cliChild=await native('add',{date:day,body:'native child',parent:cliRoot});
    await native('sync');await run('sync');
    stage('CLI to browser, root text');
    check((await run('show',{id:cliRoot})).body==='native root');
    stage('CLI to browser, child and date');
    check((await run('calendar',{page:{parent:cliRoot}})).items.some(r=>r.id===cliChild&&r.date===day));
    stage('CLI to browser, tag lookup');
    check((await run('search',{query:'tag:NativeTag'})).ids.includes(cliRoot));
    stage('concurrent edits');
    await run('edit',{id:root,revision:(await run('show',{id:root})).revision,body:marker+' web last'});
    await native('edit',{id:root,find:'last',replace:'native'});
    await native('sync');await run('sync');await native('sync');
    const merged=(await run('show',{id:root})).body;
    check(merged.includes('native')&&merged.includes('web')&&merged===await native('read',{id:root}));
    stage('review in browser');
    await run('edit',{id:child,revision:(await run('show',{id:child})).revision,body:'held edit'});
    await native('forget',{id:child});await native('sync');await run('sync');
    const review=(await run('sync-reviews')).find(r=>r.source===child);
    check(review);
    const kept=await run('resolve-sync-review',{id:child,revision:review.revision,sequence:review.sequence,choice:'keep-copy'});
    await run('sync');await native('sync');
    check(await native('read',{id:kept.copy})==='held edit');
    stage('review in CLI');
    await native('date',{id:cliChild,date:'2027-01-03'});
    await run('edit',{id:cliChild,revision:(await run('show',{id:cliChild})).revision,body:'replacement'});
    await run('sync');
    await run('forget',{id:cliChild,revision:(await run('show',{id:cliChild})).revision});
    await run('sync');await native('sync');
    const held=(await native('reviews')).find(r=>r.source===cliChild);
    check(held);
    await native('resolve',held);await native('sync');await run('sync');
    check(await native('read',{id:cliChild})==='replacement');
    stage('search');
    for(const [date,body] of [['2026-02-11','Café au lait хвърчило'],['2026-02-12','CAFE\u0301 OR'],['2027-01-02','A.b Хвърчило'],['','undated']])
      await run('add',{date,body});
    await run('sync');await native('sync');
    const vectors=JSON.parse(await readFile('test-vectors/search-query-v1/journal.json','utf8'));
    for(const [index,[query]] of vectors.entries()){
      stage('search vector '+(index+1));
      const ids=(await run('search',{query})).ids;
      check(JSON.stringify(ids)===JSON.stringify(await native('search',{query})));
    }
    return root;
}

export async function exchangeModules(run,peer,stage){
  const date='2031-07-18';
  const create=async(op,name,call)=>call(op,op==='contact-create'?{date,name}:{date,name,currency:'EUR',scale:2});
  stage('contacts and finance both directions');
  const person=await create('contact-create','Web Example',run);
  const account=await create('finance-account','Web Wallet',run);
  const posting=await run('finance-posting',{date,credit:account.id,amount:'12.34'});
  const contact=await create('contact-create','Native Example',peer);
  const nativeAccount=await create('finance-account','Native Wallet',peer);
  const income=await peer('finance-posting',{date,credit:nativeAccount.id,amount:'42.10'});
  const sync=async()=>{await run('sync');await peer('sync');await run('sync');};
  stage('sync new contacts and financial records');
  await sync();
  stage('read contacts and financial records on both devices');
  for(const [read,who,what,name,value] of [
    [peer,person,posting,'Web Example','12.34'],[run,contact,income,'Native Example','42.10']]){
    check(Object.values((await read('contact-show',{id:who.id})).fields.name).includes(name));
    check((await read('finance-show',{id:what.id})).value===value);
  }
  check((await run('contact-list')).items.some(r=>r.id===person.id));
  check((await run('finance-list')).items.some(r=>r.id===posting.id));
  stage('concurrent field and amount versions');
  for(const [call,value,amount] of [[run,'left','15.50'],[peer,'right','18.00']]){
    await call('contact-set',{id:person.id,field:'name',value});
    await call('finance-correct',{id:posting.id,base:posting.id,value:amount});
  }
  await sync();
  for(const call of [run,peer]){
    const names=(await call('contact-show',{id:person.id})).fields.name;
    check(Object.values(names).sort().join(',')==='left,right');
    const versions=await call('finance-show',{id:posting.id});
    check(versions.needsReview && versions.heads.map(h=>h.value).sort().join(',')==='15.50,18.00');
  }
  stage('resolve concurrent contact and finance versions');
  const names=(await run('contact-show',{id:person.id})).fields.name;
  const heads=(await run('finance-show',{id:posting.id})).heads.map(h=>h.id);
  await run('contact-resolve',{id:person.id,field:'name',heads:Object.keys(names),choose:Object.keys(names)[0]});
  await run('finance-resolve',{id:posting.id,heads,choose:heads[0]});
  await sync();
  check(!(await peer('contact-show',{id:person.id})).needsReview);
  check(!(await peer('finance-show',{id:posting.id})).needsReview);
  check((await run('finance-balance',{id:account.id})).balance===(await peer('finance-show',{id:posting.id})).value);
}
