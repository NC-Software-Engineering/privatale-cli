# Journal Worker

Build from the repository root with the pinned Rust toolchain, wasm32 target,
wasm-bindgen CLI 0.2.130 and cached dependencies.

```sh
bash scripts/build-worker.sh --test
node scripts/check-browser.mjs --journal
```

The first command writes a self-contained module directory to
`target/worker`, including the verified SQLite distribution and the Wasm
size in bytes. Its Node test needs JSPI, node:sqlite, libsodium and a Python
environment with [the pinned oracle dependencies](../../tests/oracles/requirements.txt).
The two measurement runs use a lazy synthetic profile of 10,000 entries
with 1 KiB of text each and a counting output stream. They report the peak
linear memory of the Wasm encoder and the process high-water mark on Linux.
They exclude the SQLite database, document index and browser UI. The second command runs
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
Crypto and either WebAssembly JavaScript Promise Integration (JSPI) or
a cross-origin isolated context with SharedArrayBuffer, Atomics and nested
module Workers. For isolation serve COOP `same-origin` and COEP `require-corp`
on the page and Worker responses. Missing prerequisites fail with
`E_UNSUPPORTED` before opening storage. The host
supplies a bearer per network command. Serve the sync routes at the same
origin. Redirects and cookie authentication are disabled.

Use the [typed commands](client.d.mts) and [operation contract](../../docs/architecture/core-operations-v1.md#worker-api-v1-and-later).
Keep passwords, recovery codes, tokens and journal contents out of logs.
The caller owns the recovery code returned at creation. Closing the Worker
releases its lock. An origin eviction requires a new join with the recovery
code and sync. Unsynced local edits cannot be recovered after eviction.

Worker API v6 syncs contacts, finance, tags and the journal. Amounts use
decimal strings. Only the boolean value `true` enables `showSensitive` on
reads or `includeSensitive` on an explicitly confirmed JSON export.

Pass a Blob to `attachment-add` with the current document revision. Success
means local acceptance. With a bearer the Worker also attempts immediate
delivery. Display pending files from `upload-status` and retry with `sync`
after reconnecting. Never re-add a file to retry a pending upload. For PNG, JPEG, WebP and GIF images the Worker attempts to store a bounded
JPEG preview in the encrypted record. `attachment-preview` reads that local
preview. Files uploaded without one can still be opened with `attachment-get`.
Use `media-cache` to set the encrypted chunk budget across sessions.
This API does not yet support purging or making conflict copies with media.

Use a WritableStream for downloads, previews, `backup` and
`export-json`. Write into a temporary destination and publish only after
both stream closure and a successful reply. A backup needs a recovery
code and access to any missing media chunks. The JSON file includes
attachment metadata. It contains plaintext and requires `confirmed: true`.

If the browser cannot transfer a WritableStream, the client relays one chunk
at a time through a MessagePort and waits for the receiver to finish each write.

Before using optional commands ask for `{op:'capabilities'}`. Use
`storagePersistence(true)` from a user gesture to request persistent storage
and display a warning for `best-effort` or `unknown`. Even a persistent
origin can be cleared by its owner. A missing profile after login may mean
that unsent local work has been lost.

`openJournal({renew})` accepts an optional async callback returning a fresh
bearer for the same session. A 401 can trigger one renewal per command with
a ten-second deadline. The server must reject unauthorized requests before
any effect. Never log the callback result. The public client terminates the
Worker after successful lock and starts a fresh locked Worker on demand.
A lock request interrupts upload preparation and in-flight sync or upload
fetches. Keep the original file until local acceptance. If a reply is lost,
inspect the document and pending uploads before repeating a command.
The Worker drops file and credential references, clears mutable scratch
buffers and releases the session. JavaScript strings, structured clones,
browser internals and data already returned to the page cannot be reliably
wiped. The host must clear its own UI, tokens and references on lock.

Use `storageStatus(journal,{request:true,previouslyEnrolled:true})` when
the host independently knows a profile existed. Surface `eviction-risk`,
`unsent-changes` and `possible-data-loss` to the user. An unavailable
unsent count is null. A new client without an external enrollment signal
cannot distinguish first use from complete origin deletion.
