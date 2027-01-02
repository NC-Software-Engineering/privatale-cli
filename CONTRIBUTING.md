# Contributing

Start with [README](README.md), [SECURITY](SECURITY.md) and the
[protocol profiles](docs/protocol/crypto-v1.md). Run the complete native,
WASM/Node, independent-oracle and real-browser checks before proposing a change.
Formatting, clippy, public-source checks and secret/advisory/license checks must
also pass. Linux is the current verification target; other platforms are future
work, not implied support from a successful WASM build.

The required PR job `verify` checks formatting, public source, secrets,
scanner behavior, dependency advisories and licenses. Before approval, the
author records the full P1–P4, browser and entropy results and the tested
commit SHA in the PR. The reviewer checks that SHA against the latest PR
commit. To repeat the suite in Actions, run **Full verification** on the
PR branch and verify the run SHA. The full suite also runs on main and tags.

Use public feature descriptions for branch names, PR titles and commit messages.
These names appear in the public merge history. Keep internal planning identifiers
and private workspace references out of them.

Keep changes focused. Protocol bytes, limits, KDF contexts and parameters need
explicit versioning/security review and cross-runtime negative tests. Do not
regenerate golden fixtures merely to make a failed implementation pass. Record
independent provenance and reproduce vectors with the separate Python oracle.
Dependency updates are separate, deliberate changes to the lockfile and review.
For document/storage changes also run `bash scripts/check-p2.sh` (including the
retained dependency probes and all-feature document/storage/crash tests). This
does not replace the separate P1/oracle, browser, audit and deny checks. See the
[implemented experimental scope](docs/architecture/p2-local-state.md); passing
these tests does not establish a production server, UI delivery, physical erase,
or complete project acceptance. Core epoch, lifecycle and HLC scenarios are in
`tests/epochs_p2.rs`, `tests/lifecycle_p2.rs` and `tests/hlc_p2.rs` under
`crates/privatale-core`. The native store's `sync::tests` cover durable inbox/ack,
complete authenticated-checkpoint installation, copy+notice/quarantine/retirement,
three clients with the deterministic relay, and real child-process crashes.
`tests/properties_p2.rs` adds randomized 2/3-replica changes with all six delivery
orders. The separate runtime harness executes the same synthetic scenarios in
native Rust and actual WASM/Node and exchanges snapshot/delta/shallow packets
both ways; a WASM compiler check alone is not runtime parity.

Before the P2 script install its test-only official glue generator, matching the
already locked library version (no production dependency graph change):

```sh
python3 scripts/bootstrap-tools.py
bash scripts/install-wasm-bindgen-cli.sh
node scripts/check-p2-runtime.mjs
```

The runtime script requires Cargo on PATH. It builds optimized native/WASM
examples, generates official Node glue under ignored `target/`, and exposes only
the generated instance to a synthetic raw-pointer test ABI. It does not stub
entropy or clocks, ship that ABI, or alter the frozen P1 bridge. The installer
checksum-verifies the published CLI archive, updates its lockfile to use
`url 2.5.9` (RUSTSEC-2026-0592), `tiny_http 0.12.2` (RUSTSEC-2026-0729,
RUSTSEC-2026-0730) and `serde_json 1.0.157` (RUSTSEC-2026-0649,
RUSTSEC-2026-0650), and audits that exact lock before installing it.
Its upstream unmaintained-package warnings are still reported. P1/oracle, actual browser and
root audit/deny remain separate mandatory checks.

The Linux local CLI/agent tests require an isolated, pinned Secret Service fixture:

```sh
bash scripts/install-oo7-daemon.sh
bash scripts/check-p3.sh
```

This runs actual agents, anonymous tmpfs editors and a real encrypted Secret
Service on a private Unix broker with temporary HOME/XDG paths, never the user's
keyring or real journals. `busd 0.9.0` is a test-only library built against the
audited workspace lock; the upstream CLI lock's vulnerable bytes package is not
used. The installer checksum-verifies the published oo7-daemon 0.7.1 archive,
updates its lockfile to use `serde_json 1.0.157` (RUSTSEC-2026-0649,
RUSTSEC-2026-0650), `zbus 6.12.0` (RUSTSEC-2026-0724, RUSTSEC-2026-0740,
RUSTSEC-2026-0752) and `zgvariant 2.1.0` (RUSTSEC-2026-0751), audits that lock,
builds the tool with it and keeps it beside the tool; the check audits that
exact lock again. Missing
provider/runtime support fails, never silently skips. See the
[local CLI scope/limits](docs/architecture/p3-linux-cli.md). Root audit/deny,
P1/P2/actual WASM, oracles and browser remain separate mandatory gates.

Vendored backports require the
[recorded provenance and integrity checks](vendor/README.md); never regenerate
vendor hashes or fixture bytes just to make a failing check pass. Preserve
third-party headers rather than replacing them with the project's header.

All examples use synthetic data. Never commit credentials, actual diary content,
private service configuration, personal workstation paths, generated binaries or
raw runtime evidence. Install the local pre-commit hook after bootstrapping the
pinned tools; CI repeats checks because hooks can be bypassed.

## Licensing and application integration

The public project is offered under AGPL-3.0-only. Preserve the full standard
source header shown in README and all third-party notices. JSON/CSV data use
license sidecars so their tested bytes are unchanged. A file's presence here
does not grant rights beyond its applicable license.

The intended model is public AGPL code with separately established rights for
the copyright holder's proprietary clients. A separate repository, WASM or FFI
does not itself establish those rights. The owner must verify ownership and
permissions before distributing a proprietary integration.

External code contributions are not accepted for merging until a reviewed
contributor agreement and process supporting that model are in place. A DCO or
ordinary AGPL contribution does not automatically grant alternative licensing
rights. This document does not ask contributors to assign rights implicitly or
claim that such an agreement already exists. Discussion and synthetic bug
reports are welcome; vulnerabilities follow SECURITY.md.
