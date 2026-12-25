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
//! Account rules and sequencing. The host supplies storage, transport and entropy.
use crate::amk_v1;
use zeroize::Zeroizing;

type Result<T> = core::result::Result<T, &'static str>;

pub fn password_policy(password: &str) -> Result<()> {
    const COMMON: &[&str] = &[
        "password1234",
        "password12345",
        "password123456",
        "123456789012",
        "1234567890123",
        "12345678901234",
        "123456789012345",
        "1234567890123456",
        "qwertyuiop12",
        "qwertyuiop123",
        "iloveyou1234",
        "adminadmin12",
        "letmein12345",
        "welcome12345",
        "changeme1234",
    ];
    if password.chars().count() < 12
        || password.len() > 1024
        || COMMON.contains(&Zeroizing::new(password.to_lowercase()).as_str())
        || password.chars().all(|c| password.starts_with(c))
    {
        return Err("E_WEAK_PASSWORD");
    }
    Ok(())
}

/// 32 bytes as 16 dash-separated groups of four lowercase hex digits.
pub fn format_code(secret: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut out = Zeroizing::new(String::with_capacity(79));
    for (i, chunk) in secret.as_chunks::<2>().0.iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        write!(&mut *out, "{:02x}{:02x}", chunk[0], chunk[1]).expect("string write");
    }
    out
}

/// Accepts the printed form with or without dashes/spaces, any case.
pub fn parse_code(code: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut digits = code.bytes().filter(|b| !matches!(b, b'-' | b' '));
    let mut nibble = || {
        digits
            .next()
            .and_then(|b| char::from(b).to_digit(16))
            .map(|n| n as u8)
            .ok_or("E_RECOVERY_CODE")
    };
    let mut out = Zeroizing::new([0u8; 32]);
    for byte in out.iter_mut() {
        *byte = (nibble()? << 4) | nibble()?;
    }
    if digits.next().is_some() {
        return Err("E_RECOVERY_CODE");
    }
    Ok(out)
}

pub fn recovery_context(owner: [u8; 16], envelope: [u8; 16]) -> amk_v1::Context {
    amk_v1::Context {
        owner_id: owner,
        envelope_id: envelope,
        format_version: 1,
        amk_version: 1,
    }
}

pub fn subtle_eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    u8::from(d == 0)
}

/// Check before reading a join code or allocating a pending device.
pub fn require_new_profile(exists: bool) -> Result<()> {
    if exists { Err("E_EXISTS") } else { Ok(()) }
}

/// Creation reserves a fresh recovery credential only after the account lookup.
pub fn create<'a, T>(
    recipients: impl IntoIterator<Item = &'a str>,
    provision: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if recipients.into_iter().any(|kind| kind == "recovery") {
        return Err("E_ACCOUNT_EXISTS");
    }
    provision()
}

/// Only reveal the code after the host has stored the pending account.
pub fn provision(
    secret: Zeroizing<[u8; 32]>,
    new_id: impl FnOnce() -> Result<[u8; 16]>,
    persist: impl FnOnce(&[u8; 32], [u8; 16]) -> Result<()>,
) -> Result<Zeroizing<String>> {
    persist(&secret, new_id()?)?;
    Ok(format_code(&secret))
}

pub struct Confirmation {
    pub code: Zeroizing<[u8; 32]>,
    pub sealed: Vec<u8>,
}

/// The host publishes the sealed envelope only after a successful re-entry.
pub fn confirm(
    code: &str,
    pending: Option<&[u8; 32]>,
    context: &amk_v1::Context,
    amk: &[u8; 32],
    fill: &mut crate::EntropySource<'_>,
) -> Result<Confirmation> {
    let given = parse_code(code)?;
    let pending = pending.ok_or("E_ALREADY_CONFIRMED")?;
    if subtle_eq(pending, &given) != 1 {
        return Err("E_RECOVERY_CODE");
    }
    let sealed = amk_v1::recovery_seal_with_entropy(context, pending, amk, fill)
        .map_err(|_| "E_KEY_WRAP")?;
    Ok(Confirmation {
        code: given,
        sealed,
    })
}

/// A retry may encounter a different ciphertext for the same key.
pub fn verify_confirmation(
    context: &amk_v1::Context,
    pending: &[u8; 32],
    amk: &[u8; 32],
    stored: &[u8],
) -> Result<()> {
    let opened =
        amk_v1::recovery_open(context, pending, stored).map_err(|_| "E_ACCOUNT_CONFLICT")?;
    if subtle_eq(&opened, amk) != 1 {
        return Err("E_ACCOUNT_CONFLICT");
    }
    Ok(())
}

pub struct Joined {
    pub amk: Zeroizing<[u8; 32]>,
    pub envelope_id: [u8; 16],
}

/// Decode only candidate recovery envelopes. The first authenticated key wins.
pub fn join<T>(
    owner: [u8; 16],
    secret: &[u8; 32],
    rows: &[T],
    recipient: impl Fn(&T) -> (&str, u32),
    decode: impl Fn(&T) -> Result<([u8; 16], Vec<u8>)>,
) -> Result<Joined> {
    for row in rows {
        if recipient(row) != ("recovery", 1) {
            continue;
        }
        let (id, bytes) = decode(row)?;
        if let Ok(amk) = amk_v1::recovery_open(&recovery_context(owner, id), secret, &bytes) {
            return Ok(Joined {
                amk,
                envelope_id: id,
            });
        }
    }
    Err("E_RECOVERY_CODE")
}

/// Continue only while a full page advances the adopted key version.
pub fn adopt_pages<T>(
    mut page: Vec<T>,
    limit: usize,
    mut version: u32,
    mut adopt: impl FnMut(&[T]) -> Result<u32>,
    mut fetch: impl FnMut(u32) -> Result<Vec<T>>,
) -> Result<()> {
    loop {
        let after = adopt(&page)?;
        if page.len() < limit || after == version {
            return Ok(());
        }
        if after < version {
            return Err("E_SYNC_PROTOCOL");
        }
        let Some(next) = after.checked_add(1) else {
            return Ok(());
        };
        page = fetch(next)?;
        version = after;
    }
}

/// A losing rotation can still have adopted keys. Persist those before returning
/// its error. A declaration is best effort and must follow durable storage.
pub trait Rotation {
    type Output;
    fn prepare(&mut self) -> Result<[u8; 32]>;
    fn rotate(&mut self, recovery: [u8; 32]) -> Result<Self::Output>;
    fn changed(&self) -> bool;
    fn save(&mut self) -> Result<()>;
    fn declare(&mut self);
    fn check_format(&mut self) -> Result<()>;
}

pub fn rotate<R: Rotation>(host: &mut R) -> Result<R::Output> {
    let recovery = host.prepare()?;
    let result = host.rotate(recovery);
    if host.changed() {
        host.save()?;
        host.declare();
    }
    let rotation = result?;
    host.check_format()?;
    Ok(rotation)
}

/// The binding is authenticated by the host before this operation. The old
/// session must belong to this device. A reply is due only after both writes.
pub fn takeover<T>(
    device: [u8; 16],
    binding: &[u8],
    account: &mut T,
    exchange: impl FnOnce(&T, [u8; 16]) -> Result<[u8; 16]>,
    save_token: impl FnOnce(&mut T) -> Result<()>,
    save_binding: impl FnOnce(&[u8; 32]) -> Result<()>,
) -> Result<&'static str> {
    if binding.len() != 32 || binding[..16] != device {
        return Err("E_ACCOUNT");
    }
    let old = binding[16..].try_into().map_err(|_| "E_ACCOUNT")?;
    let new = exchange(account, old)?;
    save_token(account)?;
    let mut updated = Zeroizing::new([0; 32]);
    updated[..16].copy_from_slice(&device);
    updated[16..].copy_from_slice(&new);
    save_binding(&updated)?;
    Ok("confirmed")
}

/// Browser profile operations run inside the worker. Its host supplies entropy and storage.
pub use crate::web_store::vault as web;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_item_v1::Error;

    #[test]
    fn policy_counts_characters_but_caps_bytes() {
        for weak in [
            "",
            "abcdefghijk",
            "Password1234",
            "яяяяяяяяяяяя",
            &"abя".repeat(257),
        ] {
            assert_eq!(password_policy(weak), Err("E_WEAK_PASSWORD"));
        }
        assert_eq!(password_policy(&"abя".repeat(256)), Ok(()));
        assert_eq!(password_policy("парола-12345"), Ok(()));
        // Policy counts Unicode scalar values before any normalization.
        assert_eq!(password_policy("0123456789é"), Err("E_WEAK_PASSWORD"));
        assert_eq!(password_policy("0123456789e\u{301}"), Ok(()));
    }

    #[test]
    fn existing_codes_keep_their_bytes() {
        let old = "0001-0203-0405-0607-0809-0a0b-0c0d-0e0f-1011-1213-1415-1617-1819-1a1b-1c1d-1e1f";
        let secret = std::array::from_fn(|i| i as u8);
        assert_eq!(format_code(&secret).as_str(), old);
        for text in [
            old.to_owned(),
            old.replace('-', ""),
            old.to_uppercase().replace('-', " "),
        ] {
            assert_eq!(*parse_code(&text).unwrap(), secret);
        }
        for bad in [
            &old[1..],
            &old.replace('-', "\t"),
            &old.replace('-', "\n"),
            &old.replace('-', "\u{a0}"),
            &old.replace('f', "ф"),
        ] {
            assert_eq!(parse_code(bad).unwrap_err(), "E_RECOVERY_CODE");
        }
    }

    #[test]
    fn creation_and_confirmation_stop_before_effects() {
        assert_eq!(require_new_profile(true), Err("E_EXISTS"));
        assert_eq!(
            create(["device", "recovery"], || panic!()),
            Err::<(), _>("E_ACCOUNT_EXISTS")
        );
        let secret = [3; 32];
        assert_eq!(
            provision(Zeroizing::new(secret), || Ok([2; 16]), |_, _| Err("E_FILE")).unwrap_err(),
            "E_FILE"
        );
        let ctx = recovery_context([1; 16], [2; 16]);
        let code = format_code(&secret);
        for (text, pending, expected) in [
            ("bad", None, "E_RECOVERY_CODE"),
            (code.as_str(), None, "E_ALREADY_CONFIRMED"),
            (code.as_str(), Some(&[4; 32]), "E_RECOVERY_CODE"),
        ] {
            assert_eq!(
                confirm(text, pending, &ctx, &[5; 32], &mut |_| panic!()).err(),
                Some(expected)
            );
        }
        assert_eq!(
            confirm(&code, Some(&secret), &ctx, &[5; 32], &mut |_| Err(
                Error::EntropyUnavailable
            ))
            .err(),
            Some("E_KEY_WRAP")
        );
    }

    #[test]
    fn confirmation_retry_and_join_authenticate_the_same_root() {
        let ctx = recovery_context([1; 16], [2; 16]);
        let secret = [3; 32];
        let key = [4; 32];
        let first = confirm(
            &format_code(&secret),
            Some(&secret),
            &ctx,
            &key,
            &mut |buf| {
                buf.fill(7);
                Ok(())
            },
        )
        .unwrap();
        verify_confirmation(&ctx, &secret, &key, &first.sealed).unwrap();
        assert_eq!(
            verify_confirmation(&ctx, &secret, &[5; 32], &first.sealed),
            Err("E_ACCOUNT_CONFLICT")
        );
        let joined = join(
            ctx.owner_id,
            &secret,
            &[("device", 1), ("recovery", 2), ("recovery", 1)],
            |x| *x,
            |x| {
                assert_eq!(*x, ("recovery", 1));
                Ok((ctx.envelope_id, first.sealed.clone()))
            },
        )
        .unwrap();
        assert_eq!(*joined.amk, key);
        assert_eq!(joined.envelope_id, ctx.envelope_id);
        let mut requests = vec![];
        adopt_pages(
            vec![2, 3],
            2,
            1,
            |page| Ok(page[1]),
            |next| {
                requests.push(next);
                Ok(vec![3, 3])
            },
        )
        .unwrap();
        assert_eq!(requests, [4]);
    }

    #[test]
    fn takeover_returns_the_recorded_result_only_after_both_writes() {
        let device = [1; 16];
        let binding = [device, [2; 16]].concat();
        let mut saved = false;
        let result = takeover(
            device,
            &binding,
            &mut saved,
            |_, old| {
                assert_eq!(old, [2; 16]);
                Ok([3; 16])
            },
            |s| {
                *s = true;
                Ok(())
            },
            |bytes| {
                assert_eq!(bytes.as_slice(), [device, [3; 16]].concat());
                Ok(())
            },
        )
        .unwrap();
        assert!(saved);
        assert_eq!(result, "confirmed");
        assert_eq!(
            serde_json::json!({"result":result}).to_string(),
            r#"{"result":"confirmed"}"#
        );
        assert_eq!(
            takeover(
                [0; 16],
                &binding,
                &mut (),
                |_, _| panic!(),
                |_| panic!(),
                |_| panic!()
            ),
            Err("E_ACCOUNT")
        );
        assert_eq!(
            takeover(
                device,
                &binding,
                &mut (),
                |_, _| Ok([4; 16]),
                |_| Err("E_FILE"),
                |_| panic!()
            ),
            Err("E_FILE")
        );
        assert_eq!(
            takeover(
                device,
                &binding,
                &mut (),
                |_, _| Ok([4; 16]),
                |_| Ok(()),
                |_| Err("E_ACCOUNT")
            ),
            Err("E_ACCOUNT")
        );
    }

    #[test]
    fn rotation_saves_adopted_versions_before_reporting_failure() {
        struct Host {
            events: Vec<&'static str>,
            save_result: Result<()>,
        }
        impl Rotation for Host {
            type Output = ();
            fn prepare(&mut self) -> Result<[u8; 32]> {
                self.events.push("prepare");
                Ok([1; 32])
            }
            fn rotate(&mut self, _: [u8; 32]) -> Result<()> {
                self.events.push("rotate");
                Err("E_SYNC_OFFLINE")
            }
            fn changed(&self) -> bool {
                true
            }
            fn save(&mut self) -> Result<()> {
                self.events.push("save");
                self.save_result
            }
            fn declare(&mut self) {
                self.events.push("declare");
            }
            fn check_format(&mut self) -> Result<()> {
                panic!()
            }
        }
        let mut host = Host {
            events: vec![],
            save_result: Ok(()),
        };
        assert_eq!(rotate(&mut host), Err("E_SYNC_OFFLINE"));
        assert_eq!(host.events, ["prepare", "rotate", "save", "declare"]);
        host.events.clear();
        host.save_result = Err("E_FILE");
        assert_eq!(rotate(&mut host), Err("E_FILE"));
        assert_eq!(host.events, ["prepare", "rotate", "save"]);
    }
}
