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
// Local synthetic harness only: exact allowlist, loopback, no directory listing.
import { cargoArtifact } from './cargo-artifacts.mjs';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
const root = new URL('../../', import.meta.url);
const routes = new Map([
  ['/', [new URL('tests/web/index.html', root), 'text/html; charset=utf-8']],
  ['/check.mjs', [new URL('tests/web/check.mjs', root), 'text/javascript; charset=utf-8']],
  ['/nonce.mjs', [new URL('tests/web/nonce.mjs', root), 'text/javascript; charset=utf-8']],
  ['/crypto-v1.mjs', [new URL('tests/web/crypto-v1.mjs', root), 'text/javascript; charset=utf-8']],
  ['/check-v1.mjs', [new URL('tests/web/check-v1.mjs', root), 'text/javascript; charset=utf-8']],
  ['/bridge-v1.wasm', [cargoArtifact('wasm32-unknown-unknown/debug/examples/browser_v1.wasm'), 'application/wasm']],
  ['/crypto.mjs', [new URL('tests/web/crypto.mjs', root), 'text/javascript; charset=utf-8']],
  ['/bridge.wasm', [cargoArtifact('wasm32-unknown-unknown/debug/examples/browser_bridge.wasm'), 'application/wasm']],
  ['/core.wasm', [cargoArtifact('wasm32-unknown-unknown/debug/privatale_core.wasm'), 'application/wasm']],
  ['/vectors.wasm', [cargoArtifact('wasm32-unknown-unknown/debug/examples/framing_vectors.wasm'), 'application/wasm']],
  ['/padme.csv', [new URL('test-vectors/padme.csv', root), 'text/plain; charset=utf-8']],
  // Browser storage probe.
  ['/storage.html', [new URL('tests/web/storage.html', root), 'text/html; charset=utf-8']],
  ['/storage-page.mjs', [new URL('tests/web/storage-page.mjs', root), 'text/javascript; charset=utf-8']],
  ['/storage-worker.mjs', [new URL('tests/web/storage-worker.mjs', root), 'text/javascript; charset=utf-8']],
  ['/store-port.mjs', [new URL('tests/web/store-port.mjs', root), 'text/javascript; charset=utf-8']],
  ['/web_store_probe.js', [cargoArtifact('web-store-probe/web_store_probe.js'), 'text/javascript; charset=utf-8']],
  ['/web_store_probe_bg.wasm', [cargoArtifact('web-store-probe/web_store_probe_bg.wasm'), 'application/wasm']],
  ['/sqlite/index.mjs', [new URL('platforms/web/vendor/sqlite-wasm/index.mjs', root), 'text/javascript; charset=utf-8']],
  ['/sqlite/sqlite3.wasm', [new URL('platforms/web/vendor/sqlite-wasm/sqlite3.wasm', root), 'application/wasm']],
  ['/sqlite/sqlite3-opfs-async-proxy.js', [new URL('platforms/web/vendor/sqlite-wasm/sqlite3-opfs-async-proxy.js', root), 'text/javascript; charset=utf-8']],
]);
const server = createServer(async (request, response) => {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Content-Security-Policy', "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'");
  const route = routes.get(request.url);
  if (request.method !== 'GET' || !route) {
    response.writeHead(404).end('Not found');
    return;
  }
  try {
    const contents = await readFile(route[0]);
    response.writeHead(200, { 'Content-Type': route[1] }).end(contents);
  } catch {
    response.writeHead(500).end('Build the WASM targets first.');
  }
});
server.listen(0, '127.0.0.1', () => {
  console.log(`Browser harness: http://127.0.0.1:${server.address().port}/`);
});
// Bounded lifetime if the operator forgets to stop the local process.
setTimeout(() => server.close(), 15 * 60 * 1000).unref();
