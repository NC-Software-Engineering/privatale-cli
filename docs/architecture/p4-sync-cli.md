# Linux CLI sync (prototype)

Experimental. Synthetic test servers and data only; no production service,
Google sign-in or hosted account is implied.

## Account model

- The account owner id comes from the authenticated session
  (`GET /sync/v1/account`) and is the `ownerId` of every item AAD, so all
  profiles of one account derive identical AAD.
- `privatale account create` creates the first profile with a fresh AMK and
  prints a one-time recovery code (32 random bytes, 16 groups of four hex
  digits). The account stays inactive until `privatale account confirm`
  re-enters the code (KEY-05); only then is the recovery envelope uploaded and
  the pending secret forgotten.
- `privatale account join` creates another profile from the recovery code: it
  downloads the recovery envelope, opens the AMK and stores it under its own
  local protection (headless password or Secret Service), with a new device id.
  Approval by an existing device (KEY-06 device path) is not implemented yet.
- A failed create/join keeps the not-yet-used device id in `device.pending`, so a
  retry with the same session does not look like a different device.

## Credentials

- The native access token is read from an owner-only file (`--token-file`),
  never from an argument or environment variable.
- The server URL, CA PEM, token and pending recovery secret are kept in
  `account.pte`, sealed (PTE0, XChaCha20-Poly1305) with a key derived from the
  AMK. Only the unlocked agent can read it. HTTPS trusts only that CA; proxy
  variables are ignored and redirects are not followed.

## `privatale sync`

One round inside the unlocked agent: push the durable outbox, pull pages,
durably receive them, apply in sequence (skipping only numbers the page
attested empty), acknowledge, then push again. `cursor_expired` or a purge
marker triggers a full checkpoint reset. Items the server refuses stay in the
outbox. The reply is a JSON summary of counts only.

Not yet implemented: client snapshots/compaction (STO-05), blob transport
(STO-06), AMK rotation (CONF-13 client side), device approval and revocation
commands, background or periodic sync.

## Checks

`scripts/check-p4.sh` runs the contract against the in-memory reference server.
`scripts/check-p4-cli-e2e.sh` runs the end-to-end CLI scenario (create,
confirm, join, offline edits, two and three profiles converging, lock/unlock,
no secrets in logs or plaintext at rest) against a real server with a test
harness.
