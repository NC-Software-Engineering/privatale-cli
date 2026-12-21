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
//! Reference-only takeover service. Mutable dispatch serializes identity and device updates.
use super::*;
use privatale_core::{amk_v1, operations::account::subtle_eq, sha256};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

pub const REFERENCE_ORIGIN: &str = "https://reference.invalid";
type Id = [u8; 16];
pub type Fill = fn(&mut [u8]) -> Result<(), privatale_core::sync_item_v1::Error>;
#[derive(Default)]
pub(super) struct State {
    challenges: HashMap<Id, Challenge>,
    issues: HashMap<u64, Vec<u64>>,
    entropy: Option<Fill>,
}
struct Challenge {
    owner: Id,
    device: Id,
    old: u64,
    new: u64,
    expires: u64,
    digest: [u8; 32],
}
fn session_id(id: u64) -> Id {
    u128::from(id).to_be_bytes()
}
fn denied() -> Fail {
    fail(403, "takeover_denied")
}
fn unavailable() -> Fail {
    fail(503, "identity_unavailable")
}
fn encode(data: &[u8]) -> String {
    b64_encode(data)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Issue {
    device_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Confirm {
    challenge_id: String,
    proof: String,
}

impl MemoryServer {
    pub fn with_entropy(entropy: Fill) -> Self {
        let mut server = Self::new();
        server.takeover.entropy = Some(entropy);
        server
    }
    fn eligible(&self, owner: Id, device: Id, sid: u64) -> Result<&Device, Fail> {
        let d = self
            .owners
            .get(&owner)
            .and_then(|o| o.devices.get(&device))
            .ok_or_else(denied)?;
        if d.revoked
            || d.self_revocation.is_some()
            || d.key.is_none()
            || d.session == sid
            || !self.sessions.values().any(|s| {
                s.owner == owner && s.id == d.session && s.revoked && s.device == Some(device)
            })
        {
            return Err(denied());
        }
        Ok(d)
    }
    pub(super) fn takeover_request(
        &mut self,
        method: &str,
        path: &str,
        q: &str,
        token: &str,
        body: &[u8],
    ) -> Result<Response, Fail> {
        let session = self
            .sessions
            .get(token)
            .filter(|s| !s.revoked)
            .ok_or_else(denied)?;
        let (owner, sid, bound) = (session.owner, session.id, session.device);
        let new = session_id(sid);
        if method == "GET" && path == "/devices/v1/session" && q.is_empty() {
            return Ok(json(
                200,
                &json!({"ownerId":uuid_string(&owner),"sessionId":uuid_string(&new)}),
            ));
        }
        if method == "GET" && path == "/devices/v1/binding" {
            let args = query(q, &["deviceId"])?;
            let device = id(args.get("deviceId").ok_or_else(denied)?)?;
            let d = self
                .owners
                .get(&owner)
                .and_then(|o| o.devices.get(&device))
                .ok_or_else(denied)?;
            if d.session != sid || bound != Some(device) {
                return Err(fail(403, "device_mismatch"));
            }
            if d.revoked {
                return Err(fail(403, "device_revoked"));
            }
            return Ok(json(
                200,
                &json!({"ownerId":uuid_string(&owner),"deviceId":uuid_string(&device),"sessionId":uuid_string(&new)}),
            ));
        }
        if method != "POST" || !q.is_empty() || bound.is_some() {
            return Err(denied());
        }
        self.takeover.challenges.retain(|_, c| c.expires > self.now);
        match path {
            "/devices/v1/takeover/challenge" => {
                let request: Issue = parse(body)?;
                let device = id(&request.device_id)?;
                let d = self.eligible(owner, device, sid)?;
                let old = d.session;
                let public: [u8; 32] = b64_decode(&d.key.as_ref().ok_or_else(denied)?.0)
                    .map_err(|_| denied())?
                    .try_into()
                    .map_err(|_| denied())?;
                let issues = self.takeover.issues.entry(sid).or_default();
                issues.retain(|t| self.now.saturating_sub(*t) < 60);
                if issues.len() >= 10
                    || self
                        .takeover
                        .challenges
                        .values()
                        .filter(|c| c.owner == owner && c.device == device && c.new != sid)
                        .count()
                        >= 4
                {
                    return Err(fail(429, "rate_limited"));
                }
                let mut fill = self.takeover.entropy;
                #[cfg(target_os = "linux")]
                let _ = fill.get_or_insert(privatale_core::os_fill);
                let mut fill = fill.take().ok_or_else(unavailable)?;
                let mut challenge = [0; 16];
                let mut proof = Zeroizing::new([0; 32]);
                fill(&mut challenge).map_err(|_| unavailable())?;
                fill(&mut *proof).map_err(|_| unavailable())?;
                if challenge == [0; 16]
                    || *proof == [0; 32]
                    || self.takeover.challenges.contains_key(&challenge)
                {
                    return Err(unavailable());
                }
                let expires = self.now.checked_add(120).ok_or_else(unavailable)?;
                let mut context = [owner, device, session_id(old), new, challenge].concat();
                context.extend(expires.to_be_bytes());
                context.extend(public);
                context.extend((REFERENCE_ORIGIN.len() as u16).to_be_bytes());
                context.extend(REFERENCE_ORIGIN.bytes());
                let frame = amk_v1::p16_seal_with_entropy(&public, &context, &proof, &mut fill)
                    .map_err(|_| unavailable())?;
                issues.push(self.now);
                self.takeover
                    .challenges
                    .retain(|_, c| c.new != sid || c.device != device);
                self.takeover.challenges.insert(
                    challenge,
                    Challenge {
                        owner,
                        device,
                        old,
                        new: sid,
                        expires,
                        digest: sha256(&proof[..]),
                    },
                );
                Ok(json(
                    200,
                    &json!({"ownerId":uuid_string(&owner),"deviceId":uuid_string(&device),"oldSessionId":uuid_string(&session_id(old)),"newSessionId":uuid_string(&new),"challengeId":uuid_string(&challenge),"expiresAt":expires,"frame":encode(&frame)}),
                ))
            }
            "/devices/v1/takeover/confirm" => {
                let request: Confirm = parse(body)?;
                let challenge = id(&request.challenge_id).map_err(|_| denied())?;
                let pending = &mut self.takeover.challenges;
                if !pending
                    .get(&challenge)
                    .is_some_and(|c| c.new == sid && c.owner == owner)
                {
                    return Err(denied());
                }
                let c = pending.remove(&challenge).ok_or_else(denied)?;
                if request.proof.len() != 43 {
                    return Err(denied());
                }
                let raw = Zeroizing::new(
                    b64_decode(&format!(
                        "{}=",
                        request.proof.replace('-', "+").replace('_', "/")
                    ))
                    .map_err(|_| denied())?,
                );
                if raw.len() != 32
                    || encode(&raw) != request.proof
                    || subtle_eq(&c.digest, &sha256(&raw)) != 1
                    || self.eligible(owner, c.device, sid)?.session != c.old
                {
                    return Err(denied());
                }
                self.owners
                    .get_mut(&owner)
                    .unwrap()
                    .devices
                    .get_mut(&c.device)
                    .unwrap()
                    .session = sid;
                self.sessions.get_mut(token).unwrap().device = Some(c.device);
                self.takeover
                    .challenges
                    .retain(|_, other| other.owner != owner || other.device != c.device);
                Ok(Response {
                    status: 204,
                    body: vec![],
                })
            }
            _ => Err(denied()),
        }
    }
}
