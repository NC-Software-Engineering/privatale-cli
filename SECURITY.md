# Security policy

This is an experimental, synthetic-data cryptography prototype. No production
release or supported journal client is available. Do not use it to protect real
journals yet. A reproducible test suite is evidence about its assertions, not an
independent security audit, certification or proof of complete key management.

## Reporting

Report vulnerabilities privately through
[GitHub vulnerability reporting](https://github.com/NC-Software-Engineering/privatale-cli/security/advisories/new).
The repository administrator must enable and verify that channel before the
first code publication. If unavailable, use an already established private
channel with the maintainer; do not put secrets or exploit details in public
issues. No response-time or bounty commitment is made at this stage.

Include affected revision, synthetic reproduction, expected/observed behavior
and impact. Never attach personal journals, account credentials, recovery keys
or unredacted memory dumps. Maintainers coordinate a fix and disclosure, assess
affected versions and publish an advisory when appropriate. Secret exposure
requires revocation/rotation by the owner; deleting a Git commit is insufficient.

## Threat and implementation limits

- Network messages, file contents and host callbacks are untrusted. Crypto
  authenticates bytes; it does not authenticate a compromised UI or OS.
- Base HPKE does not authenticate a sender. Experimental local replay/epoch and
  encrypted storage prototypes are described in `docs/architecture/p2-local-state.md`;
  they do not implement production enrollment/trust, device revocation, server
  sync authorization or complete product key management.
- Stream prefixes must not be treated as completed files. The caller must wait
  for successful `finish` before committing a complete object.
- Linux wrappers use fallible OS entropy; browser wrappers use Web Crypto.
  Deterministic fixture APIs are not safe defaults for application encryption.
- Explicit zeroization does not guarantee erasure of compiler, library, JS GC,
  OS swap, debugger or caller copies. The experimental Linux agent locks its
  owned long-lived keys; this does not certify all transient heap copies.
- CI uses synthetic data only. Raw scanner reports and browser profiles are not
  public artifacts. Dependency advisories are checked separately from vectors.

See [byte profiles](docs/protocol/crypto-v1.md),
[boundaries](docs/architecture/boundaries.md) and
[verification](docs/security/verification.md).


The experimental Linux `privatale` CLI has an independent local key agent,
mandatory locked long-lived key pages, current-UID Unix IPC, explicit Secret
Service/headless Argon2id selection and a separately protected restore marker.
These do not constitute a hardware enclave, production OS/account enrollment,
universal clone detection or complete transient-memory/backup erasure. Actual
isolated backend/CLI tests and the precise limits are documented in
[the local CLI architecture](docs/architecture/p3-linux-cli.md).

### Logical backups and history removal

An archive captures the current document epochs and locally available attachment
ciphertext. Ordinary edits and documents in trash remain in the epoch snapshots.
The writer authenticates each included attachment against its document's file
key, identity and declared size before publication. Local sync queues,
retirement markers, notifications and derived search indexes stay on the
device. An account profile refuses a backup while a known purge or history
removal awaits confirmation or local application.

New archives reflect applied history removal and purge. An older archive can
still restore the text and attachments it captured. Keep its original recovery
code for that restore. A replacement recovery code applies to archives written
with the replacement. Account encryption-key rotation can use the same
recovery code on both sides. Anyone holding an archive and its original code
can decrypt it. Anyone holding archives with the same clear code ID can link
those files. Treat older backups as copies of the original content when
deciding which files to keep or delete.

Logical restore authenticates the complete archive before publishing a
new offline profile. The profile keeps the archive's owner ID for the
restored attachment ciphertext and refuses account linking to that same
owner. A published restore contains fresh device credentials. Locally
declared omissions keep their document references and remain unavailable
until that content is supplied separately.

After a confirmed account link, the client removes the superseded offline store and its media. An interrupted cleanup resumes on unlock. External backups and filesystem snapshots have their own retention.

### Readable exports and field visibility

JSON export writes plaintext to an owner-only destination. Adding
`--attachments` writes decrypted attachment bytes. Encrypted-only entries are
omitted and sensitive versions are redacted unless the user selects
`--include-sensitive`. Local module views require `--show-sensitive` to reveal
those fields. Logical backup preserves the protected data for recovery.
Store the recovery code separately from the archive and confirm it during
profile setup. The Linux CLI and agent are tested on Linux x86_64.

### Scoped access for AI applications

The user chooses the module, tag and time scope, expiry and tools of a grant.
The agent checks each use while the profile is unlocked. Reads can disclose
plaintext to the AI client and its model. A proposal requires a separate local
acceptance, and an edit checks the saved revision at acceptance. Grant records,
the audit log and pending proposals live in the encrypted local journal
database. The audit reason is caller-provided text. Locking ends access for
the current session. A same-user process with shell access can invoke ordinary
CLI commands. See the [scoped access guide](docs/architecture/p3-linux-cli.md#scoped-cli-and-mcp-access).
