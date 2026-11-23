# privatale-cli

Public shared Rust core and Linux CLI for Privatale. The goal is to make the
cryptography, synchronization, conflict resolution and file policies auditable
and reusable by web, Android, iOS and future desktop clients.

**Current status: experimental P1 cryptography, P2 local core/storage/sync and
P3 Linux CLI/agent prototypes, not a production journal.** The preserved
`privatale-prototype` command/default Cargo target supports the original version
and Padme measurement. The separate `privatale` binary now provides local profile
init/restore, unlock/lock/timeout, CRUD, external editor and an independent key
agent with Secret Service or explicit headless Argon2id. There is **no remote
login/enrollment, HTTP sync transport or file mirror**. See the exact
[local CLI/agent commands, security boundaries and limits](docs/architecture/p3-linux-cli.md)
and [shared local core/store](docs/architecture/p2-local-state.md). Other clients
are not claimed as integrated. Public source is not a security certification.

## Build and verify

Linux x86_64 is the tested host. Install the pinned Rust toolchain from
`rust-toolchain.toml` with `rustup toolchain install 1.99.1 --profile minimal
--component rustfmt,clippy --target wasm32-unknown-unknown` (on one line).
Use Node 25.2.1 and Python 3.13.7. Independent oracles require Python
`cryptography==43.0.0`, system libsodium and libargon2. Tests load these shared
libraries through ctypes; no production code links against the Python oracles.
See [verification](docs/security/verification.md) for the environment and limits.

```sh
cargo fetch --locked
bash scripts/check-p1.sh
bash scripts/check-p2.sh
node scripts/check-browser.mjs
```

The first command restores the locked dependency cache. The checks then run
without Cargo network access. The browser runner uses an installed `google-chrome`
(or `CHROME_BIN`), a fresh temporary profile, loopback fixtures and the normal
browser sandbox; it shuts down only its own processes. It has a five-minute
limit. Debug Argon2 tests are intentionally expensive and retain the 64 MiB
parameters. Node/WASM passing does not substitute for a real browser run.

```sh
python3 scripts/bootstrap-tools.py
python3 scripts/check-public-source.py
python3 scripts/check-secrets.py tree
python3 scripts/check-secrets.py history
.tools/bin/cargo-audit audit
.tools/bin/cargo-deny check
```

Audit tools are checksum-pinned and installed only under ignored `.tools/` on
Linux x86_64. Advisory checks require a current online database and fail closed;
there is no vulnerability suppression list. Pre-commit users can run
`pre-commit install` after bootstrapping the tools. CI repeats the checks.

## Layout and design

- `crates/privatale-core`: shared byte profiles, unit/integration tests and
  temporary WASM test bridges; `crates/privatale-sync`: the Linux sync runtime
  (protocol client, reference server, keys, media and the sync cycle), which
  names no record model outside its tests (`scripts/check-sync-boundary.py`);
  `crates/privatale-cli`: the current command.
- `test-vectors`: immutable synthetic/official vectors shared across runtimes.
- `vendor`: two narrowly maintained dependency backports; see the exact source
  [provenance, integrity checks and removal policy](vendor/README.md).
- `tests/web` and `tests/oracles`: browser/Node checks and independent encoders.
- [Architecture and adapter boundaries](docs/architecture/boundaries.md).
- [Experimental document/Markdown and Linux storage APIs](docs/architecture/p2-local-state.md).
- [Local Linux CLI, independent key agent and verification](docs/architecture/p3-linux-cli.md).
- [Prototype API and limitations](docs/architecture/prototype.md).
- [Version 1 byte profiles](docs/protocol/crypto-v1.md) and
  [future sync contract boundary](docs/protocol/sync-boundary.md).
- [Security policy](SECURITY.md), [contributing](CONTRIBUTING.md),
  [third-party notices](THIRD_PARTY_NOTICES.md).

The new local command keeps profiles and its separately protected OS key vault
outside the checkout; the P1 command does not load profiles. No live credentials
or personal journals belong in tests. Optional example service configuration
does not configure an implemented remote service.

## Agent memory limit (memlock)

The `privatale` agent locks every page it maps, so its `RLIMIT_MEMLOCK` must
have a hard limit of at least 64 MiB. At startup the launcher and agent raise a lower soft limit to 64 MiB without sudo. If the hard limit is too low the agent refuses to start (`E_MEMLOCK_LIMIT`)
instead of aborting halfway through a large record or attachment. Many
distributions default to 8 MiB. On a systemd desktop, raise it for the user
manager and its services, then log in again:

```sh
sudo install -d /etc/systemd/system/user@.service.d /etc/systemd/user.conf.d
printf '[Service]\nLimitMEMLOCK=64M\n' | sudo tee /etc/systemd/system/user@.service.d/90-privatale-memlock.conf
printf '[Manager]\nDefaultLimitMEMLOCK=64M\n' | sudo tee /etc/systemd/user.conf.d/90-privatale-memlock.conf
sudo systemctl daemon-reload
```

Logins through PAM (a console or SSH) read `/etc/security/limits.d/` instead,
for example `<user> - memlock 65536`. `bash scripts/check-p3.sh` runs the real
agent and needs the same limit; CI raises it for that step.

## License

Copyright (C) 2026 NC Software Engineering

This project is licensed under the **GNU Affero General Public License v3.0 only** (AGPL-3.0-only). See [LICENSE](LICENSE) for the full text, also available at <https://www.gnu.org/licenses/agpl-3.0.html>.

Every project-authored source file starts with this header. Verified third-party
sources under `vendor/` retain their original licenses and notices, not this
header; see [third-party material](THIRD_PARTY_NOTICES.md).

Project source header:

```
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
```
