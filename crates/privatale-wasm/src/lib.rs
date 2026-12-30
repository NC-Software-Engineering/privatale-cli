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
//! Worker-only binding. The host serializes calls, including suspended requests.
#![cfg(target_arch = "wasm32")]
use privatale_core::{
    documents::{Budget, DocumentId as Id, tags::Filter},
    markdown::Markdown,
    operations::{
        self as op, Code, Host, Key, Result, account, journal as j,
        store::{Error, RecordStore},
        tags,
    },
    ports::{self, EntropySource, SessionProvider},
    web_store::{
        Rows, Storage, Updates, WebStore,
        vault::{self, Credential, Session},
    },
};
use privatale_sync::{
    machine::Failure,
    sync_v1::client::{Client, Exchange, SyncError},
    web,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value as V, json};
use std::{cell::RefCell, rc::Rc};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;
const LIMIT: Budget = Budget {
    encoded_bytes: 16 << 20,
    text_bytes: 4 << 20,
};
#[link(wasm_import_module = "./host.mjs")]
unsafe extern "C" {
    fn entropy(ptr: *mut u8, len: usize) -> i32;
    fn clock_ms() -> f64;
    fn io(ptr: *const u8, len: usize) -> i32;
    fn exchange(ptr: *const u8, len: usize, body: *const u8, size: usize, status: *mut u16) -> i32;
    fn row_io(action: u32, id: *mut u8, data: *const u8, len: usize) -> i32;
    fn receive(ptr: *mut u8, len: usize) -> i32;
}
struct Browser;
mod files;
mod modules;
impl EntropySource for Browser {
    fn fill(
        &mut self,
        b: &mut [u8],
    ) -> std::result::Result<(), privatale_core::sync_item_v1::Error> {
        // SAFETY: the Worker fills this slice synchronously.
        if unsafe { entropy(b.as_mut_ptr(), b.len()) } == 0 {
            Ok(())
        } else {
            Err(privatale_core::sync_item_v1::Error::EntropyUnavailable)
        }
    }
}
impl Host for Browser {
    fn now_ms(&self) -> Result<u64> {
        // SAFETY: no memory access.
        let now = unsafe { clock_ms() };
        if !now.is_finite() || now < 1. {
            return Err("E_CLOCK".into());
        }
        Ok(now as u64)
    }
    fn new_id(&self) -> Result<Id> {
        ports::new_id(&mut Browser).map_err(|_| "E_ENTROPY".into())
    }
}
fn receive_bytes(n: i32) -> std::result::Result<Vec<u8>, Error> {
    let mut out = vec![0; usize::try_from(n).map_err(|_| Error::Io)?];
    // SAFETY: exactly one outstanding response, copied into the live allocation.
    if unsafe { receive(out.as_mut_ptr(), out.len()) } != 0 {
        return Err(Error::Io);
    }
    Ok(out)
}
fn call(input: impl Serialize) -> std::result::Result<Vec<u8>, Error> {
    let b = serde_json::to_vec(&input).map_err(|_| Error::Io)?;
    // SAFETY: io synchronously consumes the encoded control message.
    match unsafe { io(b.as_ptr(), b.len()) } {
        -2 => Err(Error::StaleRevision),
        n => receive_bytes(n),
    }
}
struct Disk(&'static str);
impl Disk {
    fn transaction<T>(
        &self,
        expected: Option<u64>,
        work: impl FnOnce(u64) -> std::result::Result<T, Error>,
    ) -> std::result::Result<T, Error> {
        let result = (|| {
            let generation = call(("begin", self.0, expected.map(|g| g.to_string())))?;
            let generation = serde_json::from_slice::<String>(&generation)
                .map_err(|_| Error::InvalidSchema)?
                .parse()
                .map_err(|_| Error::InvalidSchema)?;
            let value = work(generation)?;
            call(("finish", self.0))?;
            Ok(value)
        })();
        if result.is_err() {
            let _ = call(("rollback", self.0));
        }
        result
    }
}
impl Storage for Disk {
    fn read(&self) -> std::result::Result<(u64, Rows), Error> {
        self.transaction(None, |generation| {
            let mut rows = Rows::new();
            loop {
                let mut id = [0; 16];
                // SAFETY: synchronous import writes one ID and retains no pointers.
                let n = unsafe { row_io(0, id.as_mut_ptr(), std::ptr::null(), 0) };
                if n == 0 {
                    break;
                }
                if rows.insert(id, receive_bytes(n)?).is_some() {
                    return Err(Error::InvalidSchema);
                }
            }
            Ok((generation, rows))
        })
    }
    fn commit(&self, g: u64, updates: Updates) -> std::result::Result<(), Error> {
        self.transaction(Some(g), |_| {
            for (mut id, body) in updates {
                let action = if body.is_some() { 1 } else { 2 };
                let data = body.as_deref().unwrap_or_default();
                // SAFETY: both slices stay live for the synchronous SQLite write.
                if unsafe { row_io(action, id.as_mut_ptr(), data.as_ptr(), data.len()) } != 0 {
                    return Err(Error::Io);
                }
            }
            Ok(())
        })
    }
}
impl Exchange for Browser {
    fn send(
        &mut self,
        method: &str,
        path: &str,
        _: &str,
        body: Option<&[u8]>,
    ) -> std::result::Result<(u16, Vec<u8>), SyncError> {
        let request = serde_json::to_vec(&(method, path)).map_err(|_| SyncError::Protocol)?;
        let mut status = 0;
        let (ptr, len) = body.map_or((std::ptr::null(), 0), |b| (b.as_ptr(), b.len()));
        // SAFETY: JS copies the request before suspension and writes the status
        // into this live stack frame before resuming the serialized Worker.
        let n = unsafe { exchange(request.as_ptr(), request.len(), ptr, len, &mut status) };
        match n {
            -2 => Err(SyncError::Unauthenticated),
            -3 => Err(SyncError::Protocol),
            _ => Ok((status, receive_bytes(n).map_err(|_| SyncError::Transient)?)),
        }
    }
}
/// The host keeps the token. It answers 401 once it holds a renewed one, and
/// the request is sent again after the account check.
struct Bearer;
impl SessionProvider for Bearer {
    fn bearer(&self) -> &str {
        "worker"
    }
    fn refresh(&mut self) -> std::result::Result<(), SyncError> {
        Ok(())
    }
}
/// Before a profile exists the session itself names the account.
fn anonymous(owner: Id) -> Client<Browser> {
    Client::with_session(Browser, Bearer, [0; 16], owner)
}
type Remote = web::AccountGuard<Browser>;
fn client(device: Id, owner: Id) -> Client<Remote> {
    Client::with_session(Remote::new(Browser, owner), Bearer, device, owner)
}
fn remote(e: SyncError) -> Code {
    match e {
        SyncError::DeviceMismatch | SyncError::DeviceRevoked => "E_SYNC_DEVICE",
        SyncError::AccountMismatch => "E_SYNC_ACCOUNT",
        SyncError::Unauthenticated => "E_SYNC_AUTH",
        SyncError::Transient => "E_SYNC_NETWORK",
        SyncError::QuotaExceeded { .. } => "E_SYNC_QUOTA",
        _ => "E_SYNC_PROTOCOL",
    }
    .into()
}
fn failure(e: Failure) -> Code {
    match e {
        Failure::Sync(s) => remote(s),
        Failure::RestoreRequired => "E_RESTORE_REQUIRED".into(),
        Failure::Store => "E_STORE".into(),
        Failure::MissingKey => "E_MISSING_KEY".into(),
        Failure::RecoveryRecipientMissing => "E_RECOVERY_RECIPIENT".into(),
        _ => "E_SYNC".into(),
    }
}
#[derive(Deserialize, Serialize)]
struct Profile {
    owner: Id,
    envelope: Id,
    sealed: Vec<u8>,
}
#[derive(Default)]
struct State {
    session: Session,
}
fn load() -> Result<Option<Profile>> {
    let bytes = call(("profile", "get")).map_err(|_| "E_STORE")?;
    serde_json::from_slice(&bytes).map_err(|_| "E_STORE".into())
}
fn req<'a>(v: &'a V, k: &str) -> Result<&'a str> {
    v.get(k).and_then(V::as_str).ok_or(Code::USAGE)
}
fn optional<'a>(v: &'a V, k: &str) -> Result<Option<&'a str>> {
    if v[k].is_null() {
        Ok(None)
    } else {
        req(v, k).map(Some)
    }
}
fn number(v: &V, k: &str) -> Result<u64> {
    req(v, k)?.parse().map_err(|_| Code::USAGE)
}
fn unlock(s: &mut Session, p: &Profile, c: Credential<'_>) -> Result<()> {
    s.unlock(
        &p.sealed,
        p.owner,
        c,
        Rc::new(Disk("journal")),
        LIMIT,
        Box::new(Browser),
    )?;
    let result = s.run(|store, key, _| {
        if store.binding().is_some() && store.minimum_format() == op::migration::REQUIRED {
            migrate_streams(store, key)?;
        }
        let ids: Vec<_> = store.uploads().iter().map(|u| u.blob).collect();
        let _ = call(("prune-uploads", ids));
        Ok(())
    });
    if result.is_err() {
        s.lock();
    }
    result
}
fn migrate_streams(s: &mut WebStore, k: Key) -> Result<()> {
    use op::{
        migration::{Step, unlock},
        tags::TagMigrationStore,
    };
    s.enable_module_cache();
    let mut catalogue = s.take_module("tags", Rc::new(Disk("tags")), Box::new(Browser))?;
    let mut migrate = |store: &mut WebStore| -> Result<bool> {
        if store.pending_tag_names().map_err(j::store_code)?.is_empty() {
            return Ok(true);
        }
        match tags::migrate_names(store, &mut catalogue, &Browser, k) {
            // Leave convertible registers intact until the outbox drains.
            Err(Code::QUEUE_FULL) => Ok(false),
            other => other.map(|()| true),
        }
    };
    let result = unlock(|step| {
        match step {
            Step::JournalTags => migrate(s),
            Step::Module(label) => {
                s.with_module(label, Rc::new(Disk(label)), Box::new(Browser), &mut migrate)
            }
        }
        .map_err(Code::as_str)
    });
    s.put_module(catalogue);
    result.map(|_| ()).map_err(Code::from)
}
fn random() -> Result<Zeroizing<[u8; 32]>> {
    let mut b = Zeroizing::new([0; 32]);
    Browser.fill(&mut *b).map_err(|_| "E_ENTROPY")?;
    Ok(b)
}
fn encode(v: impl Serialize) -> Result<V> {
    serde_json::to_value(v).map_err(|_| Code::PROTOCOL)
}
impl State {
    fn provision(&mut self, v: &V, join: bool) -> Result<V> {
        if load()?.is_some() {
            return Err("E_PROFILE_EXISTS".into());
        }
        let password = req(v, "password")?;
        account::password_policy(password)?;
        let mut probe = anonymous([0; 16]);
        let (owner, existing) = probe.enrollment().map_err(remote)?;
        let (amk, code, envelope) = if join {
            let mut c = client([0; 16], owner);
            let text = req(v, "code")?;
            let root = web::recover(&mut c, owner, text).map_err(|e| {
                if matches!(e, Failure::Crypto) {
                    Code::from("E_RECOVERY_CODE")
                } else {
                    failure(e)
                }
            })?;
            (root.amk, account::parse_code(text)?, root.envelope_id)
        } else {
            account::create(
                existing.iter().map(|r| r.recipient_type.as_str()),
                || Ok(()),
            )?;
            (random()?, random()?, Browser.new_id()?)
        };
        let sealed = vault::provision(owner, &amk, password, &code, &mut Browser)?;
        let p = Profile {
            owner,
            envelope,
            sealed,
        };
        call(("profile", "create", &p)).map_err(|_| "E_STORE")?;
        unlock(&mut self.session, &p, Credential::Password(password))?;
        if join {
            self.session.run(|s, _, secret| {
                let mut c = client(s.replica().device_id, owner);
                web::resume_join(s, &mut c, envelope, &code).map_err(failure)?;
                web::register(s, &mut c, secret).map_err(failure)?;
                check_format(s, &mut c, secret)
            })?;
            Ok(json!(true))
        } else {
            Ok(json!({"code":account::format_code(&code).as_str()}))
        }
    }
    fn dispatch(&mut self, v: &V) -> Result<V> {
        let cmd = req(v, "op")?;
        match cmd {
            "capabilities" => {
                return serde_json::from_str(include_str!("operations.json"))
                    .map_err(|_| Code::PROTOCOL);
            }
            "create" => return self.provision(v, false),
            "join" => return self.provision(v, true),
            "lock" => {
                self.session.lock();
                return Ok(json!(true));
            }
            "status" => {
                return Ok(json!(if self.session.run(|_, _, _| Ok(())).is_ok() {
                    "unlocked"
                } else if load()?.is_some() {
                    "locked"
                } else {
                    "uninitialized"
                }));
            }
            "unlock" => {
                let p = load()?.ok_or("E_NO_ACCOUNT")?;
                let c = match (optional(v, "password")?, optional(v, "code")?) {
                    (Some(p), None) => Credential::Password(p),
                    (None, Some(c)) => Credential::Recovery(c),
                    _ => return Err(Code::USAGE),
                };
                unlock(&mut self.session, &p, c)?;
                return Ok(json!(true));
            }
            _ => {}
        }
        self.session
            .run(|s, k, secret| unlocked(cmd, v, s, k, secret))
    }
}
fn check_format(store: &mut WebStore, c: &mut Client<Remote>, secret: &[u8; 32]) -> Result<()> {
    use privatale_sync::{account_format as format, keyring::Ring};
    let root = store.key(1).ok_or("E_LOCKED")?;
    let mut ring = Ring::new(&[], Some(*secret));
    for v in 2..=store.version() {
        ring.insert(v, &*store.key(v).ok_or("E_LOCKED")?);
    }
    let known = store.minimum_format();
    format::writable(known)?;
    let floor = format::reconcile_with_nonce(
        c,
        &store.account_id(),
        &root,
        &mut ring,
        known,
        op::migration::sync_floor(false),
        || {
            let mut nonce = [0; 24];
            Browser
                .fill(&mut nonce)
                .map_err(|_| format::Error::Invalid)?;
            Ok(nonce)
        },
    )
    .map_err(|e| match e {
        format::Error::Invalid => Code::from("E_FORMAT_RECORD"),
        format::Error::Transport(SyncError::NotFound) if known == 0 => "E_FORMAT_ENDPOINT".into(),
        format::Error::Transport(SyncError::NotFound) => "E_FORMAT_RECORD".into(),
        format::Error::Transport(e) => remote(e),
    })?;
    store.remember_format(floor).map_err(|_| Code::STORE)?;
    format::writable(floor)?;
    Ok(())
}
fn unlocked(cmd: &str, v: &V, s: &mut WebStore, k: Key, secret: &[u8; 32]) -> Result<V> {
    s.enable_module_cache();
    use privatale_sync::sync_v1::wire::{parse_uuid, uuid_string};
    let device = s.replica().device_id;
    let mut c = client(s.replica().device_id, s.account_id());
    privatale_sync::account_format::writable(s.minimum_format())?;
    if cmd == "profile-status" {
        let mut unsent = s.unsent_count();
        if s.binding().is_some() {
            for label in ["tags", "contacts", "finance"] {
                unsent += s.with_module(label, Rc::new(Disk(label)), Box::new(Browser), |m| {
                    Ok(m.unsent_count())
                })?;
            }
        }
        return Ok(
            json!({"confirmed":s.binding().is_some(),"rotationPending":s.pending_revoke().is_some(),
            "unsent":unsent.to_string(),"formatChecked":s.minimum_format()!=0,"quarantined":s.quarantine_count().to_string()}),
        );
    }
    if cmd == "confirm" {
        let p = load()?.ok_or("E_NO_ACCOUNT")?;
        let code = req(v, "code")?;
        vault::verify_recovery(&p.sealed, p.owner, code, &mut Browser)
            .map_err(|_| "E_RECOVERY_CODE")?;
        let context = account::recovery_context(p.owner, p.envelope);
        let registration = account::confirm(
            code,
            Some(&*account::parse_code(code)?),
            &context,
            &*s.key(1).ok_or("E_LOCKED")?,
            &mut |b| Browser.fill(b),
        )?;
        web::publish_root(s, &mut c, p.envelope, &registration).map_err(failure)?;
        web::resume_join(s, &mut c, p.envelope, &*account::parse_code(code)?).map_err(failure)?;
        if s.binding().is_none() {
            web::register(s, &mut c, secret).map_err(failure)?;
        }
        check_format(s, &mut c, secret)?;
        return Ok(json!(true));
    }
    if s.binding().is_none() {
        return Err("E_PROFILE_CONFIRM_REQUIRED".into());
    }
    if s.minimum_format() < op::migration::REQUIRED
        && !matches!(
            cmd,
            "sync" | "devices" | "takeover" | "rotate-key" | "revoke"
        )
    {
        return Err("E_FORMAT_CHECK_REQUIRED".into());
    }
    // A new login must bind this device again before it can finish the revocation.
    if s.pending_revoke().is_some()
        && !matches!(cmd, "devices" | "takeover" | "revoke" | "rotate-key")
    {
        return Err("E_ROTATION_REQUIRED".into());
    }
    let now = Browser.now_ms()? / 1000;
    match cmd {
        "contact-create" | "contact-show" | "contact-list" | "contact-set" | "contact-resolve"
        | "contact-link" | "contact-unlink" | "contact-delete" | "finance-account"
        | "finance-posting" | "finance-show" | "finance-list" | "finance-balance"
        | "finance-correct" | "finance-resolve" => modules::run(cmd, v, s, k),
        "change-password" => {
            let p = load()?.ok_or("E_NO_ACCOUNT")?;
            if p.owner != s.account_id() {
                return Err("E_UNLOCK".into());
            }
            let sealed = vault::change_password(
                &p.sealed,
                p.owner,
                device,
                req(v, "password")?,
                req(v, "newPassword")?,
                &mut Browser,
            )?;
            let replacement = Profile {
                owner: p.owner,
                envelope: p.envelope,
                sealed,
            };
            call(("profile", "replace", &p, &replacement)).map_err(|_| Code::STORE)?;
            Ok(json!(true))
        }
        "upload-status"=>Ok(V::Array(s.uploads().iter().map(|u|json!({"id":op::format_id(&u.document),"attachment":op::format_id(&u.attachment),"state":"pending"})).collect())),
        "backup" | "export-json" => files::archive(cmd, v, s, &mut c),
        "attachment-add" | "attachment-get" | "attachment-preview" | "attachment-list"
        | "media-cache" => files::media(cmd, v, s, k, &mut c),
        "sync" => {
            check_format(s, &mut c, secret)?;
            files::drain(s,&mut c)?;
            let before=s.version();
            let summary = web::sync(s, &mut c, secret, now).map_err(failure)?;
            if s.version()!=before {check_format(s,&mut c,secret)?;}
            let mut sync = |label| {
                s.with_module(label, Rc::new(Disk(label)), Box::new(Browser), |m| {
                    web::sync_module(m, &mut c, secret, now).map_err(failure)
                })
            };
            let tags = sync("tags")?;
            let contacts = sync("contacts")?;
            let finance = sync("finance")?;
            let version=s.version();
            let amk=s.key(version).ok_or("E_LOCKED")?;
            migrate_streams(s,Key{version,amk:&amk})?;
            Ok(json!({"journal":summary,"tags":tags,"contacts":contacts,"finance":finance}))
        }
        "takeover" => {
            web::takeover(s, &mut c, secret, req(v, "origin")?, now).map_err(failure)?;
            Ok(json!(true))
        }
        "devices" => {
            let current = uuid_string(&device);
            let devices = c.devices().map_err(remote)?;
            Ok(V::Array(
                devices
                    .iter()
                    .map(|d| {
                        json!({
                        "id":d.device_id,"this":current==d.device_id,
                        "status":d.status,"stale":d.stale,"lastSeenAt":d.last_seen_at
                        })
                    })
                    .collect(),
            ))
        }
        "revoke" | "rotate-key" => {
            if v["confirmed"] != true {
                return Err("E_CONFIRM_REQUIRED".into());
            }
            if cmd == "revoke" {
                let id = parse_uuid(req(v, "id")?).map_err(|_| Code::USAGE)?;
                if id == device {
                    return Err("E_REVOKE_SELF".into());
                }
                if s.pending_revoke().is_some_and(|p| p != id) {
                    return Err("E_ROTATION_REQUIRED".into());
                }
                check_format(s, &mut c, secret)?;
                let devices = c.devices().map_err(remote)?;
                let target = devices
                    .iter()
                    .find(|d| d.device_id == uuid_string(&id))
                    .ok_or(Code::NOT_FOUND)?;
                if target.status == "active" {
                    s.set_pending_revoke(Some(id)).map_err(|_| Code::STORE)?;
                    c.revoke(id).map_err(remote)?;
                }
            } else {
                check_format(s, &mut c, secret)?;
            }
            web::rotate(s, &mut c, secret, &mut |b| Browser.fill(b)).map_err(failure)?;
            check_format(s, &mut c, secret)?;
            Ok(json!(true))
        }
        _ => journal(cmd, v, s, k),
    }
}
fn tag_store<T>(s: &mut WebStore, f: impl FnOnce(&mut WebStore) -> Result<T>) -> Result<T> {
    s.with_tags(Rc::new(Disk("tags")), Box::new(Browser), f)
}

impl j::Media for Browser {
    fn note_purge(&mut self, _: Id, blobs: impl FnOnce() -> Result<Vec<Id>>) -> Result<()> {
        if blobs()?.is_empty() {
            Ok(())
        } else {
            Err("E_MEDIA".into())
        }
    }
    fn discard_purged(&mut self, _: Id) -> Result<()> {
        Err("E_MEDIA".into())
    }
}
fn journal(cmd: &str, v: &V, s: &mut WebStore, k: Key) -> Result<V> {
    let id = || req(v, "id");
    let rev = || number(v, "revision").map(Some);
    let body = || req(v, "body");
    let parent = || {
        if matches!(cmd, "move" | "tag-move") && v.get("parent").is_none() {
            Err(Code::USAGE)
        } else {
            optional(v, "parent")
        }
    };
    let name = || req(v, "name");
    let catalog = |s: &mut WebStore| tag_store(s, |t| tags::catalog(t, false));
    match cmd {
        "add" => {
            let mut d = j::draft(s, &Browser, req(v, "date")?, body()?, parent()?)?;
            if let Some(names) = v.get("tags") {
                tag_store(s, |t| {
                    for n in names.as_array().ok_or(Code::USAGE)? {
                        tags::set_named(
                            t,
                            &Browser,
                            k,
                            d.entry_mut(),
                            n.as_str().ok_or(Code::USAGE)?,
                        )?;
                    }
                    Ok(())
                })?;
            }
            Ok(json!(op::format_id(&j::add(s, &Browser, k, d)?)))
        }
        "show" | "begin-edit" => {
            let t = if cmd == "show" {
                j::show(s, id()?)?
            } else {
                j::begin_edit(s, id()?)?
            };
            Ok(json!({"body":t.body,"revision":t.revision}))
        }
        "markdown" => {
            let mut tree = encode(Markdown::new(body()?).tree())?;
            for node in tree["nodes"].as_array_mut().ok_or(Code::PROTOCOL)? {
                if let Some(start) = node.pointer_mut("/node/open/list") {
                    wide(start)
                }
            }
            Ok(tree)
        }
        "describe" => encode(j::describe(s, id()?, "text", |_, _| Ok(vec![]))?),
        "summaries" => {
            let ids: Vec<&str> = v["ids"]
                .as_array()
                .ok_or(Code::USAGE)?
                .iter()
                .map(|id| id.as_str().ok_or(Code::USAGE))
                .collect::<Result<_>>()?;
            let cat = catalog(s)?;
            encode(j::summaries(s, &ids, &cat)?)
        }
        "list" => encode(j::list(s)?),
        "calendar" | "trash-list" => {
            let request =
                j::PageRequest::parse(&v.get("page").cloned().unwrap_or(json!({})).to_string())?;
            let filter = if let Some(tag) = &request.tag {
                Some(Filter::new(tag, Some(&catalog(s)?)))
            } else {
                None
            };
            encode(j::page(
                s,
                &request,
                if cmd == "calendar" {
                    j::List::Journal
                } else {
                    j::List::Trash
                },
                filter.as_ref(),
            )?)
        }
        "search" => {
            let cat = catalog(s)?;
            encode(j::search(
                s,
                optional(v, "mode")?.unwrap_or("query"),
                req(v, "query")?,
                || Ok(Some(cat)),
            )?)
        }
        "edit" => encode(j::edit(s, &Browser, k, id()?, rev()?, body()?)?.as_str()),
        "edit-replace" => encode(
            j::edit_replace(s, &Browser, k, id()?, rev()?, &v["patch"].to_string())?.as_str(),
        ),
        "edit-date" => {
            encode(j::edit_date(s, &Browser, k, id()?, rev()?, req(v, "date")?)?.as_str())
        }
        "move" => encode(j::move_to(s, &Browser, k, id()?, rev()?, parent()?)?.as_str()),
        "remove" => {
            j::remove(s, &Browser, k, id()?, rev()?)?;
            Ok(json!(true))
        }
        "trash-restore" => {
            j::trash_restore(s, &Browser, k, id()?, rev()?)?;
            Ok(json!(true))
        }
        "forget" => encode(j::forget(s, k, id()?, rev()?, || Ok(true))?.as_str()),
        "purge" | "purge-discard-unapplied" => {
            j::purge(s, &Browser, k, id()?, rev()?, cmd != "purge", &mut Browser)?;
            Ok(json!(true))
        }
        "sync-reviews" => encode(j::reviews(s)?),
        "resolve-entry-review" => {
            j::resolve_entry_review(s, &Browser, k, id()?, rev()?, req(v, "choice")?)?;
            Ok(json!(true))
        }
        "resolve-sync-review" => {
            let (review, choice) = j::select_review(
                s,
                id()?,
                rev()?,
                Some(number(v, "sequence")?),
                req(v, "choice")?,
            )?;
            let r = j::resolve_review(
                s,
                review,
                choice,
                k,
                Browser.now_ms()? / 1000,
                |_, _| Browser.new_id(),
                |blobs| {
                    if blobs.is_empty() {
                        Ok(())
                    } else {
                        Err("E_MEDIA".into())
                    }
                },
            )?;
            Ok(
                json!({"copy":r.copy.as_ref().map(|id|op::format_id(id)),"followersDeferred":r.followers_deferred}),
            )
        }
        "tags" => tags::list(
            &catalog(s)?,
            v.get("limit").map_or(Ok(100), |n| {
                n.as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(Code::USAGE)
            })?,
            optional(v, "cursor")?,
        ),
        "tag-create" => tag_store(s, |t| tags::create(t, &Browser, k, name()?, parent()?)),
        "tag-rename" | "tag-move" | "tag-delete" => tag_store(s, |t| {
            tags::change(
                t,
                &Browser,
                k,
                id()?,
                match cmd {
                    "tag-rename" => tags::Change::Rename(name()?),
                    "tag-move" => tags::Change::Move(parent()?),
                    _ => tags::Change::Delete,
                },
            )
        }),
        "tag-purge" => tag_store(s, |t| {
            tags::purge(t, &Browser, k, id()?, v["confirmed"] == true)
        }),
        "set-tag" => {
            j::set_tag(
                s,
                id()?,
                rev()?,
                k,
                catalog,
                (v["tag"].as_str(), v["present"].as_bool()),
                &Browser,
            )?;
            Ok(json!(true))
        }
        _ => Err("E_COMMAND".into()),
    }
}
fn wide(v: &mut V) {
    match v {
        V::Number(n) => *v = V::String(n.to_string()),
        V::Array(a) => a.iter_mut().for_each(wide),
        V::Object(o) => o.values_mut().for_each(wide),
        _ => {}
    }
}
thread_local! {
 static STATE:RefCell<State>=RefCell::new(State::default());
 static BUFFER:RefCell<Zeroizing<String>>=RefCell::new(Zeroizing::new(String::new()));
}
#[wasm_bindgen(js_name=coreApiVersion)]
pub fn version() -> u32 {
    6
}
#[wasm_bindgen]
pub fn prepare(input: String) {
    BUFFER.with(|b| *b.borrow_mut() = Zeroizing::new(input))
}
#[unsafe(no_mangle)]
pub extern "C" fn execute() {
    let input = BUFFER.with(|b| b.take());
    let mut request: V = serde_json::from_str(&input).unwrap_or(V::Null);
    let reply = STATE.with(|state| {
        let mut s = state.borrow_mut();
        let result = s.dispatch(&request);
        let events = op::events::for_reply(s.session.take_events());
        match result {
            Ok(mut value) => {
                if request["op"] != "markdown" {
                    wide(&mut value)
                }
                json!({"ok":true,"value":value,"events":events})
            }
            Err(e) => json!({"ok":false,"error":{"code":e.as_str()},"events":events}),
        }
    });
    use zeroize::Zeroize;
    fn clear(value: &mut V) {
        match value {
            V::String(text) => text.zeroize(),
            V::Object(fields) => fields.values_mut().for_each(clear),
            V::Array(values) => values.iter_mut().for_each(clear),
            _ => {}
        }
    }
    clear(&mut request);
    let mut reply = reply;
    BUFFER.with(|b| *b.borrow_mut() = Zeroizing::new(reply.to_string()));
    clear(&mut reply);
}
#[wasm_bindgen]
pub fn reply() -> String {
    BUFFER.with(|b| std::mem::take(&mut **b.borrow_mut()))
}
