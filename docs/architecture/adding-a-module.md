# Adding a module to the Linux client

The contacts module is a working example. Start with a stable label, a numeric
type and an explicit schema/rules version. Register its descriptor in
`crates/privatale-core/src/stream_v1.rs`. The authenticated typed header on a
Change or Snapshot must match both the registered versions and the derived
owner-scoped stream. Unsupported items wait in that stream. Reuse the
existing store, encryption, key rotation and sync engine.

Implement the commands in the agent. The CLI sends user actions to the
unlocked profile over its Unix socket. The implementation in
`crates/privatale-cli/src/agent/contacts.rs` opens the per-module store,
installs the account key versions, validates changes, then uses a revision-
checked local commit. Account identities and release receipts live in the main
profile database. Selecting the contacts stream is local to that profile and
device. Physical schema changes require a numbered transactional migration
and restart tests using records with unsent edits. An incompatible rules
change needs a new descriptor and old-reader parking coverage.

A contact field has a set of live version IDs. Replacements name the versions
observed during the edit. Building the view from the encrypted record
preserves concurrent proposals across restart, delivery order and checkpoint
recovery. An explicit decision verifies the set the user actually reviewed.
Relationships retain target IDs. A deleted target leaves the source intact.

Links between modules are optional. In the fixture module,
`test-record-add DATE --contact CONTACT_ID` stores a reference in the source.
`test-record-open-contact TASK_ID` reads local state. It returns a contact only
after checking source readability, target selection and target privacy in the
same profile. Missing targets and deleted contacts have distinct outcomes.
For a disabled or never-selected target, the caller can leave the link alone
or choose `--enable` to select contacts, exchange that stream and retry.
Other installed modules keep their local selections.

In a separate composition expose only its CLI commands and restrict its sync
round to its own streams, as in `privatecon`. Test two independent profiles
against a local TLS server with synthetic data. Exercise independent edits,
conflicts, restart, release, late selection and a cursor older than the stream
checkpoint. Test a second owner and locked profile as well.

```sh
bash scripts/check-b32-host.sh --privatecon
bash scripts/check-b32-host.sh --integration
python3 scripts/check-sync-boundary.py
python3 scripts/check-public-source.py
```

For a paused module, `modules-release --sizes` previews local file bytes.
The group operation skips pending changes. The explicit single-module command
`modules-release --sync finance` exchanges the paused stream once, checks
the uploaded receipts, then frees its local files if the final transaction
confirms the same state. Inspect the returned per-module status and reason.
A successful release leaves the module paused until the user enables it.
