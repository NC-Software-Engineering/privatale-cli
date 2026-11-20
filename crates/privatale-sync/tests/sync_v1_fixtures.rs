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
#![cfg(target_os = "linux")]
//! The public synthetic wire examples parse into the typed contract, survive a
//! round trip unchanged, and the invalid ones are refused by the reference server.
use privatale_sync::sync_v1::{server::MemoryServer, wire::*};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/sync-v1-wire.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn roundtrip<T: Serialize + DeserializeOwned>(v: &Value, name: &str) -> T {
    let typed: T =
        serde_json::from_value(v[name].clone()).unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(
        serde_json::to_value(&typed).unwrap(),
        v[name],
        "{name} changed on round trip"
    );
    typed
}

#[test]
fn examples_round_trip_and_validate() {
    let v = vectors();
    let push: PushRequest = roundtrip(&v, "pushRequest");
    for i in &push.items {
        i.validate().unwrap();
    }
    roundtrip::<PushResponse>(&v, "pushResponse");
    roundtrip::<PushResponse>(&v, "pushRejected");
    let epoch: PushRequest = roundtrip(&v, "pushEpochRequest");
    assert!(epoch.items.iter().all(|i| i.base_seq.is_some()));
    for i in &epoch.items {
        i.validate().unwrap();
    }
    let pull: PullResponse = roundtrip(&v, "pullResponse");
    for i in &pull.items {
        i.to_delivery([0xa0; 16]).unwrap();
    }
    roundtrip::<SnapshotRequest>(&v, "snapshotRequest")
        .item
        .validate()
        .unwrap();
    roundtrip::<SnapshotResponse>(&v, "snapshotResponse");
    roundtrip::<CheckpointResponse>(&v, "checkpointResponse");
    roundtrip::<AckRequest>(&v, "ackRequest");
    roundtrip::<DevicesResponse>(&v, "devicesResponse");
    roundtrip::<EnvelopesRequest>(&v, "envelopesRequest");
    let e: ErrorBody = roundtrip(&v, "errorCursorExpired");
    assert_eq!((e.error.as_str(), e.min_seq), ("cursor_expired", Some(7)));
    roundtrip::<ErrorBody>(&v, "errorQuota");
}

#[test]
fn reference_server_refuses_every_invalid_example() {
    let v = vectors();
    let invalid = v["invalidPushRequests"].as_object().unwrap();
    assert!(invalid.len() >= 12);
    for (name, body) in invalid {
        let mut s = MemoryServer::new();
        s.issue_session([0xa0; 16], "t");
        let r = s.handle(
            "POST",
            "/sync/v1/push",
            Some("t"),
            body.to_string().as_bytes(),
        );
        assert_eq!(r.status, 400, "{name} accepted");
        let e: ErrorBody = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(e.error, "invalid_request", "{name}");
    }
    let mut s = MemoryServer::new();
    s.issue_session([0xa0; 16], "t");
    let ok = s.handle(
        "POST",
        "/sync/v1/push",
        Some("t"),
        v["pushRequest"].to_string().as_bytes(),
    );
    assert_eq!(ok.status, 200);
    // sync-v1 §3: an epoch that starts a document from an empty log.
    let mut s = MemoryServer::new();
    s.issue_session([0xa0; 16], "t");
    let epoch = s.handle(
        "POST",
        "/sync/v1/push",
        Some("t"),
        v["pushEpochRequest"].to_string().as_bytes(),
    );
    assert_eq!(epoch.status, 200);
    let r: PushResponse = serde_json::from_slice(&epoch.body).unwrap();
    assert_eq!(r.results[0].status, "stored");
}

#[test]
fn errors_never_echo_tokens_or_payloads() {
    let v = vectors();
    let mut s = MemoryServer::new();
    s.issue_session([0xa0; 16], "secret-token-value");
    let body = v["invalidPushRequests"]["unknownField"].to_string();
    for (token, target) in [
        ("secret-token-value", "/sync/v1/push"),
        ("wrong-secret-token", "/sync/v1/push"),
        ("secret-token-value", "/nope"),
    ] {
        let r = s.handle("POST", target, Some(token), body.as_bytes());
        let text = String::from_utf8(r.body).unwrap();
        assert!(
            !text.contains("secret") && !text.contains("UFRJ") && text.len() < 64,
            "{text}"
        );
    }
}
