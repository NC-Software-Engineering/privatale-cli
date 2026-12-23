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
// SQLite oo1. The host sees opaque byte arrays and stream generations.
function mediaCache(main,db,available){
  const sql=(statement,bind)=>db.exec({sql:statement,bind});
  db.exec(`CREATE TABLE IF NOT EXISTS chunks(seq INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE, body BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS stage(name TEXT PRIMARY KEY, body BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS cache_config(id INTEGER PRIMARY KEY, budget INTEGER);
    CREATE TABLE IF NOT EXISTS recent(seq INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE);`);
  if(main!==db && main.selectValue("SELECT 1 FROM sqlite_master WHERE type='table' AND name='chunks'")){
    // Copy, commit and verify before retiring either old table. A crash between
    // commits leaves the originals in place and the copy can be repeated.
    main.exec('BEGIN IMMEDIATE');
    try{
      db.exec('BEGIN IMMEDIATE');
      try{
        for(const table of ['chunks','stage']){
          main.exec({sql:'SELECT name,body FROM '+table,bind:[],rowMode:'array',callback:([name,body])=>{
            sql('INSERT OR REPLACE INTO '+table+'(name,body) VALUES(?,?)',[name,body]);
            if(!db.selectValue('SELECT 1 FROM '+table+' WHERE name=? AND body=?',[name,body]))
              throw Error('E_STORE');
          }});
        }
        if(db.selectValue('PRAGMA integrity_check')!=='ok')throw Error('E_STORE');
        db.exec('COMMIT');
      }catch(e){db.exec('ROLLBACK');throw e;}
      main.exec('DROP TABLE chunks; DROP TABLE stage; COMMIT');
    }catch(e){main.exec('ROLLBACK');throw e;}
  }
  db.exec('INSERT OR IGNORE INTO recent(name) SELECT name FROM chunks ORDER BY seq');
  let used=Number(db.selectValue('SELECT coalesce(sum(length(body)),0) FROM chunks'));
  let limit=Math.min(available,Number(db.selectValue('SELECT budget FROM cache_config WHERE id=1')??500_000_000));
  function trim(){
    while(used>limit){
      const name=db.selectValue('SELECT name FROM recent ORDER BY seq LIMIT 1');
      if(!name)throw Error('E_STORE');
      const n=Number(db.selectValue('SELECT length(body) FROM chunks WHERE name=?',[name])??0);
      sql('DELETE FROM chunks WHERE name=?',[name]);
      sql('DELETE FROM recent WHERE name=?',[name]);
      used-=n;
    }
  }
  trim();
  return (action,name,data)=>{
    if(action===0)return sql('INSERT OR REPLACE INTO stage VALUES(?,?)',[name,data]);
    if(action===1)return db.selectValue('SELECT body FROM stage WHERE name=?',[name]);
    const prefix=name.split('/')[0]+'/%';
    if(action===4)return sql('DELETE FROM stage WHERE name LIKE ?',[prefix]);
    if(action===6){
      const size=Number(db.selectValue('SELECT coalesce(sum(length(body)),0) FROM chunks WHERE name LIKE ?',[prefix]));
      sql('DELETE FROM chunks WHERE name LIKE ?',[prefix]);
      used-=size;
      return sql('DELETE FROM recent WHERE name LIKE ?',[prefix]);
    }
    if(action===5){
      const requested=Number(name.split('/')[1]);
      sql('INSERT OR REPLACE INTO cache_config VALUES(1,?)',[requested]);
      limit=Math.min(available,requested);
      return trim();
    }
    const body=action===3?db.selectValue('SELECT body FROM chunks WHERE name=?',[name]):data;
    if(body&&body.length<=limit){
      sql('INSERT OR REPLACE INTO recent(name) VALUES(?)',[name]);
      if(action!==3){
        const previous=Number(db.selectValue('SELECT length(body) FROM chunks WHERE name=?',[name])??0);
        sql('INSERT OR REPLACE INTO chunks(name,body) VALUES(?,?)',[name,body]);
        used+=body.length-previous;
        trim();
      }
    }
    return body;
  };
}

export function storage(db,media=db,available=Infinity) {
  db.exec('PRAGMA secure_delete=ON');
  db.exec(`CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS outgoing(blob TEXT, part INTEGER, body BLOB NOT NULL,
      PRIMARY KEY(blob,part)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS control(stream TEXT PRIMARY KEY, generation TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS records(stream TEXT, id BLOB, body BLOB NOT NULL,
      PRIMARY KEY(stream,id)) WITHOUT ROWID`);
  if (db.selectValue('PRAGMA integrity_check') !== 'ok') throw new Error('E_STORE');
  const sql = (statement, bind) => db.exec({sql:statement, bind});
  let cache;
  try { cache=mediaCache(db,media,available); }
  catch {
    // A damaged or full cache must not prevent journal access. Keep its files
    // intact. Downloads can refetch chunks. Outgoing uploads use the journal.
    cache=()=>{throw Error('E_STORE');};
  }
  // Exactly one synchronous transaction per Worker. Never suspend while it is open.
  let tx;
  return (op, stream, value, changes) => {
    if(op==='prune-uploads'){
      // Only after authenticated open, under the exclusive profile lock.
      const keep=new Set(stream.map(id=>id.join('.')));
      const ids=[];
      db.exec({sql:'SELECT DISTINCT blob FROM outgoing',bind:[],rowMode:'array',
        callback:([id])=>ids.push(id)});
      for(const id of ids)if(!keep.has(id))sql('DELETE FROM outgoing WHERE blob=?',[id]);
      return null;
    }
    if(op==='cache'){
      const [id,part]=value.split('/');
      if(stream===7)return sql('INSERT INTO outgoing VALUES(?,?,?)',[id,Number(part),changes]);
      if(stream===8)return db.selectValue('SELECT body FROM outgoing WHERE blob=? AND part=?',[id,Number(part)]);
      if(stream===9)return sql('DELETE FROM outgoing WHERE blob=?',[id]);
      return cache(stream,value,changes);
    }
    if (op === 'profile') {
      if (stream === 'get') {
        const bytes = db.selectValue('SELECT body FROM profile WHERE id=1');
        return bytes == null ? null : JSON.parse(new TextDecoder().decode(bytes));
      }
      if(stream==='replace'){
        const encode=item=>new TextEncoder().encode(JSON.stringify(item));
        sql('UPDATE profile SET body=? WHERE id=1 AND body=?',[encode(changes),encode(value)]);
        if(Number(db.selectValue('SELECT changes()'))!==1)throw Error('E_STORE');
        return null;
      }
      if (stream !== 'create') throw new Error('E_STORE');
      sql('INSERT INTO profile VALUES(1,?)',[new TextEncoder().encode(JSON.stringify(value))]);
      return null;
    }
    if(op==='rollback'){
      if(tx){ tx=undefined; db.exec('ROLLBACK'); }
      return null;
    }
    if(op==='begin'){
      if(tx)throw Error('E_STORE');
      const write=value!==null;
      db.exec(write?'BEGIN IMMEDIATE':'BEGIN');
      tx={stream,write,after:null};
      const current=db.selectValue('SELECT generation FROM control WHERE stream=?',[stream])??'0';
      if(write && current!==value)throw Error('E_STALE_REVISION');
      tx.generation=current;
      return current;
    }
    if(!tx)throw Error('E_STORE');
    if(op==='finish' && stream===tx.stream){
      if(tx.write)sql('INSERT OR REPLACE INTO control VALUES(?,?)',[stream,String(BigInt(tx.generation)+1n)]);
      db.exec('COMMIT');
      tx=undefined;
      return null;
    }
    if(op==='next' && !tx.write){
      let row=null;
      db.exec({sql:'SELECT id,body FROM records WHERE stream=?'+(tx.after?' AND id>?':'')+' ORDER BY id LIMIT 1',
        bind:tx.after?[tx.stream,tx.after]:[tx.stream],rowMode:'array',callback:([id,body])=>{
          if(id.length!==16 || !body.length)throw Error('E_STORE');
          tx.after=id.slice();
          row=[tx.after,body.slice()];
        }});
      return row;
    }
    if(op==='put' && tx.write){
      if(value===null)sql('DELETE FROM records WHERE stream=? AND id=?',[tx.stream,stream]);
      else sql('INSERT OR REPLACE INTO records VALUES(?,?,?)',[tx.stream,stream,value]);
      return null;
    }
    throw Error('E_STORE');
  };
}

export async function openStore() {
  const quiet = () => {};
  globalThis.sqlite3ApiConfig = {debug:quiet, log:quiet, warn:quiet, error:quiet};
  const sqlite = await (await import('./sqlite/index.mjs')).default();
  const pool = await sqlite.installOpfsSAHPoolVfs({
    name:'privatale-v1', directory:'/privatale-v1', initialCapacity:6,
    preserveOnInitFailure:true
  });
  const db = new pool.OpfsSAHPoolDb('/journal.sqlite3');
  let media=null,available=Infinity;
  try{media=new pool.OpfsSAHPoolDb('/media.sqlite3');}catch{ /* optional cache */ }
  try{
    const {quota,usage}=await navigator.storage.estimate();
    if(Number.isFinite(quota-usage))available=Math.max(0,Math.floor((quota-usage)/2));
  }catch{ /* keep the configured limit */ }
  return storage(db,media,available);
}
