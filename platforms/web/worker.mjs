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
import { openStore } from './storage.mjs';

let token;
async function send(method, path, body) {
  if (!token || !path.startsWith('/') || new URL(path,location.origin).origin !== location.origin)
    throw new Error('E_SYNC_AUTH');
  const res = await fetch(path, {
    method, redirect:'error', credentials:'omit', cache:'no-store', mode:'same-origin',
    headers:{Authorization:'Bearer '+token,'Content-Type':path.includes('/chunks/')?'application/octet-stream':'application/json'},
    body:body === null ? undefined : Uint8Array.from(body),
    signal:AbortSignal.timeout(60000)
  });
  return [res.status, Array.from(new Uint8Array(await res.arrayBuffer()))];
}
function reject(code) { postMessage({type:'error',code}); }
navigator.locks.request('privatale-journal-v1',{ifAvailable:true},async lock => {
  if (!lock) return reject('E_OTHER_TAB');
  if (!WebAssembly.Suspending || !WebAssembly.promising) return reject('E_UNSUPPORTED');
  const {connect} = await import('./core.mjs');
  const core = await connect(await openStore(), send);
  let serial = Promise.resolve();
  self.onmessage = ({data:{id,command,bearer}}) => {
    serial = serial.then(async () => {
      token = bearer;
      try {
        if (command.op === 'takeover') command.origin = location.origin;
        const response = await core.request(command);
        postMessage({type:'reply', id, response});
        if (response.error?.code === 'E_WORKER') self.close();
      } finally { token = undefined; }
    }).catch(() => { reject('E_WORKER'); self.close(); });
  };
  postMessage({type:'ready', coreApiVersion:core.coreApiVersion});
  // The dedicated Worker lifetime bounds the Web Lock and all OPFS handles.
  await new Promise(() => {});
}).catch(() => reject('E_STORE'));
