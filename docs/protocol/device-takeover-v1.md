# Device takeover for Linux and web, version 1

The in-memory reference server supports this contract. The synthetic
origin is `https://reference.invalid`. The reference transport serializes
identity checks and device updates under one server lock. Its session
revocation hook simulates an authoritative end of the old session.
Production deployment requires the same atomicity at the identity boundary.

A session ID is a non-nil UUID for a single authenticated login. It is
stable across access token refreshes and independent of bearer bytes. A new
login receives a fresh ID that is never reused. Identity must persist the
owner, session ID, binding and terminal revocation or expiry state. An old
session qualifies as inactive only when it can neither authorize requests
nor refresh credentials, including previously issued credentials. An
unavailable identity service or an ambiguous state must prevent takeover.
A missing session row, owner mismatch or expired access token alone does
not prove inactivity. The identity authority checks terminal revocation,
the credential epoch and both idle and absolute session expiry.
Verify this condition again atomically with confirmation. Treat the public
application origin as configured by the host, including any nondefault port.
Never derive it from untrusted forwarding headers.

Legacy CLI profiles without a sealed binding return `E_BINDING_REQUIRED`.
Current clients save the binding at synchronization. Repeating takeover
with the same bound session succeeds. This observable change is tested
separately from the historical CLI transcript.

The web Worker stores the verified binding in the encrypted journal
manifest. Offline unlock uses the existing device without a server call.
After a new login the Worker uses the authenticated origin, previous
binding and device secret. It verifies the new binding before saving it.
A session response for a different owner fails locally with
`E_SYNC_PROTOCOL` before a challenge is requested. An active old session
or a foreign device returns `DeviceMismatch` (`E_SYNC_DEVICE`).
Retrying the same successful session reconciles a lost reply. The tag
stream uses the same device. No token belongs in the manifest.

The Linux command `privatale account takeover --token-file FILE` requires an unlocked profile and a previously sealed binding obtained from `GET /devices/v1/binding?deviceId=…` with the old session. The new bearer is independently identified by `GET /devices/v1/session` (`ownerId`, `sessionId`). The agent verifies the new binding before persisting the new bearer; rerunning with the same token reconciles a lost reply. If the old binding was never saved and the old session is inactive, use account join instead. Both operations require TLS and the same authenticated new session. Identity, not the request body, supplies its owner and session ID. Never log proofs, tokens, private keys or challenge bodies. Responses are not cacheable.

1. `POST /devices/v1/takeover/challenge` accepts `{"deviceId":"<uuid>"}`. Require an active device with an immutable registered X25519 key, a different session binding and an authoritatively inactive old session. An expired bearer alone is insufficient. On success respond 200 with `ownerId`, `deviceId`, `oldSessionId`, `newSessionId`, `challengeId` (canonical lowercase UUID strings), `expiresAt` (integer Unix seconds) and `frame` (unpadded base64url). Generate a random challenge ID, 32-byte random proof and fresh ephemeral key per issue. Lifetime at most 120 seconds. Keep only a verifier of the proof, bound to the context, until consumption/expiry.
2. Only open a challenge obtained in response to the client's own takeover request; compare the owner, device and new session with local authenticated expectations. Never decrypt user-supplied frames for others. `POST /devices/v1/takeover/confirm` accepts `challengeId` and `proof` (32 bytes, unpadded base64url). Compare the verifier in constant time. Recheck expiry (`now < expiresAt`), owner, session validity and device eligibility. Consume and replace the expected old binding atomically; two competing confirmations cannot both succeed. No progress or key fields change. Return 204 only on confirmed success. Missing or invalid authentication: 401; unavailable Identity: fail closed; never expose the reason another owner's device is ineligible. No fallback to ordinary device registration on failed confirmation.

## Binary profile

RFC 9180 Base mode: DHKEM(X25519, HKDF-SHA256) `0x0020`, HKDF-SHA256 `0x0001`, ChaCha20Poly1305 `0x0003`. Context is the concatenation of the five UUIDs above in the listed order (16 network-order bytes each), expiry as unsigned 64-bit big endian and the 32-byte registered public key, then uint16 big-endian byte length and ASCII canonical HTTPS origin. Both sides derive the origin independently from trusted service configuration (never a response field or an untrusted Host header). Use URL-standard origin serialization: lowercase ASCII host, bracketed IPv6, omit default port 443, no trailing slash. Reject redirects. HPKE `info` is ASCII `privatale/p16/proof/v1`, one zero byte, then context. Header = ASCII `PTP1` followed by the 32-byte encapsulated key. Seal exactly the 32-byte proof in the first message (sequence zero), using the whole header as AAD. Frame = header followed by ciphertext and tag, exactly 84 bytes. Reject any other length or magic before decryption. This is not an AMK envelope, signature, or standalone server authentication mechanism.

[Fixed synthetic vector](../../test-vectors/p16-v1.csv): all columns lowercase hex; `ephemeral_sk` is the raw X25519 sender private input, not HPKE DeriveKeyPair IKM. Never use these fixture keys for live challenges. `cargo test -p privatale-core --test p16_v1` checks independent opening and rejects altered context fields and AMK header substitution.

## Failure and admission rules

Require application/json and reject unknown or duplicate fields (400 `invalid_request`). Reject a new session already bound to another device. The client requires matching locally known old session, a non-nil challenge ID, and an unexpired expiry no more than 120 seconds ahead. If it lacks the expected binding, do not attempt takeover. An ineligible/foreign device, bad proof, expiry, replay or lost race yields the same 403 `takeover_denied`; do not automatically retry. Identity unavailable: 503 `identity_unavailable`; retry from challenge issuance. For the same device and new session a fresh issue supersedes its previous challenge; allow at most four pending per device and ten issues per authenticated session per rolling minute (429 `rate_limited`). A wrong proof from the bound session consumes that challenge only. Store SHA-256 of the uniform random proof, not the proof. Confirm must also fence concurrent Identity revocation; the implementation must remain disabled until this boundary is demonstrated on its intended store.
