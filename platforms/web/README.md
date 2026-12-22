# Journal Worker

Build from the repository root with the pinned Rust toolchain, wasm32 target,
wasm-bindgen CLI 0.2.130 and cached dependencies.

```sh
bash scripts/build-worker.sh --test
node scripts/check-browser.mjs --journal
```

The first command writes a self-contained module directory to
`target/worker`, including the verified SQLite distribution and the Wasm
size in bytes. Its Node test needs JSPI and node:sqlite. The second runs
headless Chrome with the real CLI and an ephemeral loopback reference
server. The CLI needs the same isolated test environment and locked memory
limit as the host integration suite.

Serve that directory on HTTPS (loopback for tests) with JavaScript module
and application/wasm MIME types. Return the following CSP on the page and
Worker scripts.

```text
default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; worker-src 'self'; connect-src 'self'
```

Import the client from an external module.

```js
import {openJournal} from './client.mjs';

const journal = await openJournal();
try {
  const reply = await journal.request({op:'status'});
  if (reply.ok) renderStatus(reply.value);
} finally {
  journal.close();
}
```

Use one origin per profile. Web Locks exclude other tabs before OPFS opens.
SQLite uses opfs-sahpool in a dedicated Worker. The browser needs Web
Crypto and WebAssembly JavaScript Promise Integration (JSPI). The host
supplies a bearer per network command. Serve the sync routes at the same
origin. Redirects and cookie authentication are disabled.

Use the [typed commands](client.d.mts) and [operation contract](../../docs/architecture/core-operations-v1.md#worker-api-v1).
Keep passwords, recovery codes, tokens and journal contents out of logs.
The caller owns the recovery code returned at creation. Closing the Worker
releases its lock. An origin eviction requires a new join with the recovery
code and sync. Unsynced local edits cannot be recovered after eviction.
