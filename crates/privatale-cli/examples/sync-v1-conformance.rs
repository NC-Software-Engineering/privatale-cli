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

//! Runs the public `/sync/v1` conformance scenarios against a real server.
//!
//! Environment (all required): `PRIVATALE_SYNC_URL`, `PRIVATALE_SYNC_CA` (PEM
//! path, the only trust anchor), `PRIVATALE_HARNESS_URL` and
//! `PRIVATALE_HARNESS_SECRET_FILE`. The harness endpoint belongs to an isolated
//! test host that mints synthetic sessions and controls its test clock; it is
//! not part of the wire contract. Prints one JSON line per scenario; exit code 1
//! if any scenario fails. Never prints tokens, secrets or payloads.
#[cfg(target_os = "linux")]
fn main() {
    use privatale_cli::sync_v1::{
        conformance::{Harness, run_each},
        http::HttpExchange,
    };
    use std::time::Duration;
    use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};
    use zeroize::Zeroizing;

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| {
            eprintln!("missing {name}");
            std::process::exit(2)
        })
    }

    struct Remote {
        sync: String,
        harness: String,
        ca: Vec<u8>,
        secret: Zeroizing<String>,
        agent: ureq::Agent,
    }

    impl Remote {
        fn control(&self, path: &str, body: serde_json::Value) -> serde_json::Value {
            let mut r = self
                .agent
                .post(format!("{}{path}", self.harness))
                .header("X-Harness-Secret", self.secret.as_str())
                .content_type("application/json")
                .send(body.to_string().as_bytes())
                .unwrap_or_else(|_| panic!("harness {path} unreachable"));
            assert_eq!(r.status().as_u16(), 200, "harness {path}");
            serde_json::from_slice(&r.body_mut().read_to_vec().expect("harness body"))
                .expect("harness json")
        }
    }

    impl Harness for Remote {
        type Ex = HttpExchange;
        fn session(&mut self, owner: u8) -> (HttpExchange, Zeroizing<String>) {
            let v = self.control("/__harness/session", serde_json::json!({ "owner": owner }));
            let token = Zeroizing::new(v["token"].as_str().expect("token").to_string());
            (
                HttpExchange::new(&self.sync, &self.ca).expect("sync url/ca"),
                token,
            )
        }
        fn advance_days(&mut self, days: u64) {
            self.control(
                "/__harness/advance",
                serde_json::json!({ "seconds": days * 86_400 }),
            );
        }
        fn set_quota(&mut self, owner: u8, bytes: u64) {
            self.control(
                "/__harness/quota",
                serde_json::json!({ "owner": owner, "bytes": bytes }),
            );
        }
        fn set_media_quota(&mut self, owner: u8, bytes: u64) {
            self.control(
                "/__harness/media-quota",
                serde_json::json!({ "owner": owner, "bytes": bytes }),
            );
        }
        fn crash_after_next_snapshot_write(&mut self) -> bool {
            self.control("/__harness/crash-next-snapshot", serde_json::json!({}));
            true
        }
    }

    let ca = std::fs::read(env("PRIVATALE_SYNC_CA")).expect("CA file");
    let secret = Zeroizing::new(
        std::fs::read_to_string(env("PRIVATALE_HARNESS_SECRET_FILE"))
            .expect("secret file")
            .trim()
            .to_string(),
    );
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::new_with_certs(&[
            Certificate::from_pem(&ca).expect("CA PEM")
        ]))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .https_only(true)
        .timeout_global(Some(Duration::from_secs(60)))
        .build()
        .into();
    let mut remote = Remote {
        sync: env("PRIVATALE_SYNC_URL"),
        harness: env("PRIVATALE_HARNESS_URL"),
        ca,
        secret,
        agent,
    };
    // `--mint <slot> <file>`: write one synthetic session token to an
    // owner-only file for CLI end-to-end tests, then exit.
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--test-progress" {
        let token = Zeroizing::new(std::fs::read_to_string(&args[2]).expect("token file"));
        let r = remote.control(
            "/__harness/progress",
            serde_json::json!({"token":token.as_str()}),
        );
        println!("{}", r["digest"].as_str().expect("digest"));
        return;
    }
    if args.len() == 3 && args[1] == "--revoke-test-session" {
        let token = std::fs::read_to_string(&args[2]).expect("token file");
        remote.control("/__harness/revoke", serde_json::json!({"token":token}));
        return;
    }
    if args.len() == 4 && args[1] == "--mint" {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let slot: u8 = args[2].parse().expect("slot");
        let (_, token) = remote.session(slot);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&args[3])
            .expect("token file");
        f.write_all(token.as_bytes()).expect("write token");
        return;
    }
    // `--advance-days <n>`: move the isolated test server's clock (SYNC-08).
    if args.len() == 3 && args[1] == "--advance-days" {
        remote.advance_days(args[2].parse().expect("days"));
        return;
    }
    // One line per scenario as soon as it ends (flushed), so an interrupted
    // remote run still shows every finished scenario. `ms` is the scenario's
    // wall-clock duration in milliseconds.
    let (mut total, mut failed) = (0, 0);
    let mut started = std::time::Instant::now();
    run_each(&mut remote, |name, r| {
        use std::io::Write;
        let ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        total += 1;
        let line = match r {
            Ok(()) => serde_json::json!({ "scenario": name, "status": "PASS", "ms": ms }),
            Err(e) => {
                failed += 1;
                serde_json::json!({ "scenario": name, "status": "FAIL", "reason": e, "ms": ms })
            }
        };
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}")
            .and_then(|()| out.flush())
            .expect("stdout");
        started = std::time::Instant::now();
    });
    println!(
        "{}",
        serde_json::json!({ "total": total, "failed": failed })
    );
    std::process::exit(i32::from(failed > 0));
}

#[cfg(not(target_os = "linux"))]
fn main() {}
