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
export function storage(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS profile(id INTEGER PRIMARY KEY CHECK(id=1), body BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS control(stream TEXT PRIMARY KEY, generation TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS records(stream TEXT, id BLOB, body BLOB NOT NULL,
      PRIMARY KEY(stream,id)) WITHOUT ROWID`);
  if (db.selectValue('PRAGMA integrity_check') !== 'ok') throw new Error('E_STORE');
  const sql = (statement, bind) => db.exec({sql:statement, bind});
  return (op, stream, value, changes) => {
    if (op === 'profile') {
      if (stream === 'get') {
        const bytes = db.selectValue('SELECT body FROM profile WHERE id=1');
        return bytes == null ? null : JSON.parse(new TextDecoder().decode(bytes));
      }
      if (stream !== 'create') throw new Error('E_STORE');
      sql('INSERT INTO profile VALUES(1,?)',[new TextEncoder().encode(JSON.stringify(value))]);
      return null;
    }
    if (!['read','commit'].includes(op)) throw new Error('E_STORE');
    db.exec(op === 'read' ? 'BEGIN' : 'BEGIN IMMEDIATE');
    try {
      const current = db.selectValue('SELECT generation FROM control WHERE stream=?',[stream]) ?? '0';
      let result = null;
      if (op === 'read') {
        const rows = [];
        db.exec({sql:'SELECT id,body FROM records WHERE stream=?',bind:[stream],
          rowMode:'array', callback: ([id,body]) => { rows.push([Array.from(id),Array.from(body)]); }});
        result = [current, rows];
      } else {
        if (value !== current) throw new Error('E_STALE_REVISION');
        for (const [id,body] of changes) {
          const key = Uint8Array.from(id);
          if (body === null) sql('DELETE FROM records WHERE stream=? AND id=?',[stream,key]);
          else sql('INSERT OR REPLACE INTO records VALUES(?,?,?)',[stream,key,Uint8Array.from(body)]);
        }
        sql('INSERT OR REPLACE INTO control VALUES(?,?)',[stream,String(BigInt(value)+1n)]);
      }
      db.exec('COMMIT');
      return result;
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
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
  return storage(db);
}
