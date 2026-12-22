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
export function openJournal() {
  return new Promise((resolve,reject) => {
    const worker = new Worker(new URL('./worker.mjs',import.meta.url),{type:'module'});
    let serial = 0, closed = false;
    const pending = new Map();
    function stop(code='E_LOCKED') {
      closed = true;
      worker.terminate();
      for (const complete of pending.values()) complete({ok:false,error:{code},events:[]});
      pending.clear();
      reject({code});
    }
    function request(command,bearer) {
      if (closed) return Promise.resolve({ok:false,error:{code:'E_LOCKED'},events:[]});
      const id = ++serial;
      return new Promise(resolve => {
        pending.set(id,resolve);
        try {worker.postMessage({id,command,bearer},command.output?[command.output]:[]);}
        catch {pending.delete(id);resolve({ok:false,error:{code:'E_FILE'},events:[]});}
      });
    }
    worker.onerror = event => { event.preventDefault(); stop('E_WORKER'); };
    worker.onmessage = ({data}) => {
      if (data.type === 'error') stop(data.code);
      if (data.type === 'ready') resolve({coreApiVersion:data.coreApiVersion, request, close:()=>stop()});
      if (data.type === 'reply') {
        pending.get(data.id)?.(data.response);
        pending.delete(data.id);
        if (data.response.error?.code === 'E_WORKER') stop('E_WORKER');
      }
    };
  });
}
