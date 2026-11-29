# Synchronization boundary

The wire contract is [sync-v1.md](sync-v1.md): push/pull/checkpoint/snapshot/ack,
devices, key envelopes and blobs, with typed errors, limits and retry rules.
`sync_item_v1` remains the cryptographic envelope profile that every item
carries; the server stores and orders those envelopes without opening them.

Public parts: the contract, synthetic wire examples
([sync-v1-wire.json](../../test-vectors/sync-v1-wire.json)), the typed client,
the in-memory reference server and the conformance scenarios
(`crates/privatale-sync/src/sync_v1/`). The server implementation stays private
and must pass the same scenarios; no server code or operational configuration
is exported.

The client must verify authenticated envelopes before applying content. A blob
prefix is not a complete file: `Reader::finish` must succeed before a caller
commits the complete object. Server acceptance alone is not crypto verification.
Session credentials belong to transport/OS capabilities, not serialized journals
or diagnostic logs. No deployment hostname, OAuth secret or production dataset
is necessary to specify or test this boundary.
