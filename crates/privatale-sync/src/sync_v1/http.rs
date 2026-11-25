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

//! HTTPS [`Exchange`] over `ureq`/rustls. Trusts only an explicitly supplied CA
//! (no bundled or system roots in this prototype), ignores proxy environment
//! variables, never follows redirects and never logs headers or bodies.
use super::client::{Exchange, SyncError};
use std::time::Duration;
use ureq::{
    Agent,
    tls::{Certificate, RootCerts, TlsConfig, TlsProvider},
};
use zeroize::Zeroizing;

const MAX_RESPONSE: u64 = 16 << 20;

pub struct HttpExchange {
    agent: Agent,
    base: String,
}

/// `https://host[:port]`, or plain `http://` only to a loopback address.
fn check_base(base: &str) -> Result<(), SyncError> {
    let rest = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or(SyncError::InvalidRequest)?;
    let authority = rest.trim_end_matches('/');
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return Err(SyncError::InvalidRequest);
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (h, rest) = v6.split_once(']').ok_or(SyncError::InvalidRequest)?;
            (&authority[..h.len() + 2], rest.strip_prefix(':'))
        }
        None => match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    if host.is_empty()
        || port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(SyncError::InvalidRequest);
    }
    if base.starts_with("http://") && !matches!(host, "127.0.0.1" | "[::1]" | "localhost") {
        return Err(SyncError::InvalidRequest);
    }
    Ok(())
}

impl HttpExchange {
    /// `ca_pem` is the only trust anchor for HTTPS.
    pub fn new(base: &str, ca_pem: &[u8]) -> Result<Self, SyncError> {
        check_base(base)?;
        let ca = Certificate::from_pem(ca_pem).map_err(|_| SyncError::InvalidRequest)?;
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::new_with_certs(&[ca]))
            .build();
        let agent: Agent = Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .https_only(base.starts_with("https://"))
            .timeout_global(Some(Duration::from_secs(60)))
            .user_agent("privatale-cli")
            .build()
            .into();
        Ok(Self {
            agent,
            base: base.trim_end_matches('/').to_string(),
        })
    }
}

impl Exchange for HttpExchange {
    fn send_octets(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: &[u8],
    ) -> Result<(u16, Vec<u8>), SyncError> {
        if !target.starts_with('/') || method != "PUT" {
            return Err(SyncError::InvalidRequest);
        }
        let url = format!("{}{target}", self.base);
        let auth = Zeroizing::new(format!("Bearer {bearer}"));
        let sent = self
            .agent
            .put(&url)
            .header("Authorization", auth.as_str())
            .content_type("application/octet-stream")
            .send(body);
        self.finish(sent)
    }
    fn send(
        &mut self,
        method: &str,
        target: &str,
        bearer: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        if !target.starts_with('/') {
            return Err(SyncError::InvalidRequest);
        }
        let url = format!("{}{target}", self.base);
        let auth = Zeroizing::new(format!("Bearer {bearer}"));
        let sent = match (method, body) {
            ("GET", None) => self
                .agent
                .get(&url)
                .header("Authorization", auth.as_str())
                .call(),
            ("DELETE", None) => self
                .agent
                .delete(&url)
                .header("Authorization", auth.as_str())
                .call(),
            ("POST", Some(b)) => self
                .agent
                .post(&url)
                .header("Authorization", auth.as_str())
                .content_type("application/json")
                .send(b),
            ("PUT", Some(b)) => self
                .agent
                .put(&url)
                .header("Authorization", auth.as_str())
                .content_type("application/json")
                .send(b),
            _ => return Err(SyncError::InvalidRequest),
        };
        self.finish(sent)
    }
}

impl HttpExchange {
    fn finish(
        &self,
        sent: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> Result<(u16, Vec<u8>), SyncError> {
        let mut response = sent.map_err(|e| classify(&e))?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE)
            .read_to_vec()
            .map_err(|_| SyncError::Transient)?;
        Ok((status, bytes))
    }
}

/// A failed TLS handshake is a configuration problem, not a transient one:
/// retrying it with backoff would only hide a wrong CA or an impostor.
fn classify(e: &ureq::Error) -> SyncError {
    use ureq::Error as E;
    match e {
        E::Tls(_) | E::Rustls(_) | E::Pem(_) | E::TlsRequired => SyncError::Tls,
        // rustls reports handshake failures through the I/O layer. Only the
        // error's type and kind are inspected; nothing is logged.
        E::Io(io) if format!("{io:?}").contains("InvalidCertificate") => SyncError::Tls,
        E::HostNotFound | E::ConnectionFailed => SyncError::Offline,
        E::Io(io)
            if matches!(
                io.kind(),
                std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::NotConnected
            ) =>
        {
            SyncError::Offline
        }
        _ => SyncError::Transient,
    }
}

#[cfg(test)]
mod tests {
    use super::check_base;

    #[test]
    fn plain_http_only_to_loopback_and_no_paths_or_credentials() {
        for ok in [
            "https://sync.example:8443",
            "https://sync-server:8443/",
            "http://127.0.0.1:9000",
            "http://[::1]:9",
            "http://localhost:5",
        ] {
            assert!(check_base(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://sync.example",
            "http://10.0.0.1:80",
            "ftp://x",
            "https://",
            "https://h/path",
            "https://u@h",
            "https://h?x",
            "sync.example",
        ] {
            assert!(check_base(bad).is_err(), "{bad}");
        }
    }
}
