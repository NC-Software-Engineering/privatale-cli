# Shared core and host boundaries

The public core owns serialization, cryptographic verification and, as those
features are implemented, document/CRDT, synchronization, conflict and file
policies. The public CLI consumes the same implementation. The public browser binding is in
`privatale-wasm` and `platforms/web`.

UI applications and server implementation can live separately. Their builds
must pin an identifiable public source revision or artifact digest, with valid
licensing rights. This repository must build without any private checkout,
private package registry, account credential or live service.

Stable byte profiles remain separate from the experimental P2 APIs. Optional
`documents` implements a Loro/Markdown model subset; Linux `native-store` adds
SQLCipher state and a separate ciphertext outbox with atomic cursor commits.
See the [actual scope and missing lifecycle](p2-local-state.md); neither feature
is a complete product journal/sync API. The Loro and columnar backports are part of this
public source; SQLCipher is target-gated and must not enter the WASM boundary.

The host interfaces live in `privatale-core::ports`. Storage traits are defined
in `operations::store` and re-exported by the ports module with `documents`.

| Trait | Responsibility | Linux implementation |
| --- | --- | --- |
| `SyncTransport` | Exchange bounded JSON or binary requests and typed failures | `privatale-sync::sync_v1::http::HttpExchange` over ureq |
| `SessionProvider` | Supply the bearer and renew within the same device session | A fixed `Zeroizing<String>` reports authentication failure if renewal is unavailable |
| `SecureKeyStore` | Protect the marker and unlock into host-owned key memory | CLI `profile::ProfileKeys` wraps Secret Service or headless password envelopes |
| `EntropySource` | Fill random bytes or abort the operation | `OsEntropy` uses getrandom |
| `Clock` | Read Unix milliseconds or report a clock error | `SystemClock` uses the system clock |
| `RecordStore`, `Store`, `ApplyStore`, `ReplicationStore`, `Inbox`, `Outbox` | Commit records and queued changes together, authenticate deliveries, maintain checkpoints and cursors | `native_store::SyncStore` over SQLCipher, `MailboxTransport` and `LockedMailbox` |

`privatale-sync::machine::Machine` advances a round through push, pull and
maintenance using the typed client. Dropping a round leaves the next round
to resume from durable store state. The Linux driver in `sync_engine`
provides key installation, revocation checks, media and mailbox access.
The WASM build uses `privatale-sync::web::Web`, `WebStore` and the
`Browser` exchange. The round performs I/O via its driver and client.
The Worker serializes commands and uses JSPI for asynchronous HTTP and
file streams when available. Without JSPI the host must serve the page
and Worker with COOP `same-origin` and COEP `require-corp`. A nested
module Worker owns Wasm and OPFS. Only it waits on Atomics while the
outer Worker handles HTTP, cancellation, renewal and file streams.
The JS adapter uses the generated thumbnail policy from the core.
The sync client directly calls `Exchange`. `Round` orders phases and
`Machine` executes them, including multiple requests during a pull.
SQLite transactions and binary row transfers are synchronous.
The browser consumes `operations::Host::now_ms` and `EntropySource`.
`web_store::vault` uses `SecureKeyStore` for the local marker. The JS
client supplies optional renewal on 401 independently of the Linux
`SessionProvider`. A fixed Linux bearer cannot renew itself.

The CLI's platform adapters belong here. App adapters may live with the UI but
must not duplicate cryptography, conflict resolution or file policy. The server
authenticates users and enforces ownership, while encrypted content remains
opaque to it. Wire schemas/conformance fixtures are public; server controller,
database and deployment implementations are not prerequisites for public tests.

Open code is inspectable, not automatically trusted. Network/file input and host
callbacks are untrusted. The UI/OS can still observe plaintext, interfere with
entropy, or misrepresent what happened. This core does not defend against a
compromised client. FFI or a repository boundary is not a licensing exemption;
see [contribution and integration policy](../../CONTRIBUTING.md).
