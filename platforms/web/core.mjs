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
import init, { prepare, reply, coreApiVersion } from './privatale_wasm.js';
import { attach, beginFiles, endFiles, hasJSPI } from './host.mjs';

export async function connect(store, send, source) {
  const wasm = await init(source ? {module_or_path: source} : undefined);
  attach(wasm, store, send);
  const run = hasJSPI?WebAssembly.promising(wasm.execute):wasm.execute;
  let tail = Promise.resolve();
  let failed = false;
  function request(command,signal) {
    // Suspended Rust frames hold mutable session borrows until run resolves.
    const next = tail.then(async () => {
      if (failed) throw new Error('E_WORKER');
      // Loro also asks the platform for entropy when creating a document.
      // Detect a missing or failed host before entering infallible library calls.
      if(!['lock','status','capabilities'].includes(command.op)){
        try {
          const probe=new Uint8Array(32);
          crypto.getRandomValues(probe);
          if(!probe.some(Boolean))throw Error();
        } catch {return {ok:false,error:{code:'E_ENTROPY'},events:[]};}
      }
      const fileError={ok:false,error:{code:'E_FILE'},events:[]};
      let result, input;
      try {
        try {input=hasJSPI?await beginFiles(command,signal):command;}
        catch {return fileError;}
        prepare(JSON.stringify(input));
        await run();
        result=JSON.parse(reply());
      } finally {
        try {await endFiles(result?.ok===true);}
        catch {result=fileError;}
      }
      return result;
    }).catch(() => {
      failed = true;
      return {ok:false, error:{code:'E_WORKER'}, events:[]};
    });
    tail = next;
    return next;
  }
  return {request, coreApiVersion:coreApiVersion()};
}
