# Verification and reproducibility

At the initial split on 2026-11-11, the workspace preserved the existing
cryptographic behavior while splitting library and command. The command remained
`privatale-prototype`. All eight CSV/JSON vector files retained their original
bytes, and all 42 external Cargo.lock package records were unchanged. Workspace
package records and imports/fixture paths were the intentional structural changes.
This is a historical split observation, not the current dependency inventory.

Local reference environment: Linux x86_64, Rust/Cargo 1.99.1, Node 25.2.1,
Python 3.13.7, cryptography 43.0.0, libsodium 1.0.18 (distribution package
1.0.18-1ubuntu0.25.10.1), libargon2 package 0~20190702+dfsg-4build1.
Chromium version is recorded by the browser runner. The lockfile fixes Rust
dependencies; CI pins the Ubuntu 24.04 amd64 oracle packages to libsodium23
1.0.18-1ubuntu0.24.04.1 and libargon2-1 0~20190702+dfsg-4build1, and prints their
installed versions. A missing package version fails instead of silently
substituting another one. GitHub's Ubuntu runner and browser receive updates,
so byte-for-byte identical binaries across
all future runner images are not promised. The shared byte vectors must still
match exactly. Runtime changes require observing the full suite again.

`scripts/check-p1.sh` covers 39 native assertions/tests, 12 JS adapter tests,
24 shared Padmé vectors, native/Node WASM cases, independent Python oracles,
formatting/clippy and Argon2 measurements. `scripts/check-browser.mjs` executes
the actual synthetic page with a fresh Chrome profile and verifies the completed
result, including AMK/blob, Web Crypto entropy failures and t3/t4 Argon2 tuples.
Build success or Node WASM results alone are not browser acceptance.

`scripts/check-browser.mjs --storage` is the browser storage probe, with
synthetic entries in a fresh Chrome profile: what the core seals and stores
through SQLite in the origin private file system is read back unchanged, a
second tab cannot open the store, transactions stopped by killing the
renderer process are whole or absent after a restart, and a copy of the
browser's files holds none of the text, tags, dates or the password. It does
not cover other browsers, loss of power, or the browser removing the data;
see the [browser storage draft](../protocol/storage-web-v1.md).

Public-source and secret checks operate on publishable paths. The pre-commit
scanner reads exact staged bytes (not unstaged replacements); the CI scans the
tree and full public history. Only five generic-api-key detections in the exact
known official HPKE JSON vector may be classified as public test material,
after a SHA-256 check. No blanket test-directory allowlist or baseline is used.
Raw matches and scan diagnostics are withheld; reports show rule/path/line only.
URL/path checks supplement secret detection, but do not prove absence of all
personal data or undisclosed secrets.

Audit/deny tools are pinned in `scripts/tools.json`. Advisory results require
successful database refresh and are separate from crypto test evidence. A green
test suite never overrides an advisory failure.

The optional Linux storage dependency is pinned to `rusqlite 0.42.0`, using
`libsqlite3-sys 0.40.0` and `sqlcipher-src 420.0.0` (SQLCipher 4.20.0 / SQLite
3.54.1), replacing the bundle affected by RUSTSEC-2026-0502. The dependency probe
checks the actual linked cipher and SQLite versions as well as encrypted
transaction/reopen behavior. Run `bash scripts/check-p2-dependencies.sh` in
addition to P1/browser and audit/deny checks. These probes do not implement or
prove a document API, persistent outbox/cursor schema or process-crash recovery.
The separate `bash scripts/check-p2.sh` now also runs the implemented experimental
document/store and real child-process crash tests; P1/oracle, browser, audit and
deny commands remain separate mandatory checks. Their [scope and limitations](../architecture/p2-local-state.md)
do not amount to full storage/sync conformance or power-loss certification.

CI does not publish packages,
deploy a service, receive production secrets or upload raw evidence. Required
checks, branch rules and private vulnerability reporting are repository-admin
settings to verify before the first approved code push.

The local preparation and its private source mapping are reviewed before
publication. Hosted CI results can only be observed after an approved push;
local success is not a claim that hosted jobs have already run.

Observed locally on 2026-11-11: the pre-split and migrated full suites both
passed (39 native, 12 JS plus shared WASM/oracle checks); real Chrome
157.0.8103.50 completed the migrated page with all expected counters. RustSec
audit and cargo-deny passed after database refresh. Six isolated scanner cases
covered official-vector acceptance, staged-byte inspection, historical deleted
credentials and rejection of a modified vector. These observations use only
synthetic data and do not establish production readiness or hosted CI success.


## Local Linux CLI and real OS-backend isolation

`bash scripts/check-p3.sh` adds the new CLI agent's unit tests, actual headless
frontend/agent CRUD/editor/restore/timeout/slowloris/crash lifecycle and an actual
Secret Service run. Install the pinned test-only provider as CONTRIBUTING.md
specifies. Its broker is compiled from `busd 0.7.0` with the workspace Cargo.lock
(including bytes1.12.1), not the standalone upstream CLI lock with the known
bytes advisory. The latter was rejected/uninstalled, not ignored or suppressed.
The root graph and separate provider lock are audited independently.

Tests create/delete only their own synthetic `/tmp/privatale-p3-*` and
`/dev/shm/privatale-p3-*` profiles/runtime files, start/stop only their own agents,
and use a private Unix bus, temporary HOME/XDG data and synthetic keyring.
No sudo, system-service edits, live keyring, network account or real journals are
required. Credential tests use actual kernel peer UID plus a negative UID policy
unit seam; they do not claim a real second-user test under elevated privileges.
Locked key pages' kernel flags, explicit wipe and fail-closed zero-memlock case
are exercised in isolated test processes. This is not memory-erasure certification.
Failed/stale/interrupted external edits must not be mislabeled successful commits.
