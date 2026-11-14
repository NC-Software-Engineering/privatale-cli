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
//! Single-writer Linux agent. No key material is ever returned over IPC.
use crate::{
    Result, Safe,
    profile::{self, BUDGET, Config, Paths},
    secure::{self, PinnedKeys},
    wire::{self, Reply, Request},
};
use privatale_core::{
    documents::Entry,
    native_store::{Store, SyncStore},
};
use std::{
    fs,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
mod allocation;

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn interrupted(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
pub fn signals() -> Result<()> {
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = interrupted as *const () as usize;
    action.sa_flags = 0;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } != 0 {
            return Err("E_SIGNAL");
        }
    }
    Ok(())
}
pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}
struct Active {
    store: SyncStore,
    keys: PinnedKeys,
    /// AMK versions above 1 and the device envelope key (CONF-13).
    ring: crate::keyring::Ring,
    last: Instant,
    /// When a sync round last purged expired trash (CONF-06).
    last_trash_check: Option<Instant>,
}
/// How often a sync round also looks for records due for purging.
const TRASH_CHECK: Duration = Duration::from_secs(3600);
struct SocketGuard(std::path::PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
pub fn serve(p: &Paths, timeout: Duration) -> Result<()> {
    if timeout.is_zero() || timeout > Duration::from_secs(86400) {
        return Err("E_TIMEOUT");
    }
    // Process-local, before every SQLite use, including profile init/restore.
    allocation::install()?;
    signals()?;
    let _lease = p.lease()?;
    let mut c = if p.config().exists() {
        Some(Config::read(p)?)
    } else {
        None
    };
    let socket = p.socket();
    if let Ok(m) = fs::symlink_metadata(&socket) {
        if !m.file_type().is_socket() || m.uid() != secure::uid() || m.mode() & 0o777 != 0o600 {
            return Err("E_SOCKET");
        }
        // Exclusive DB lease means no legitimate same-profile writer is active.
        fs::remove_file(&socket).safe("E_SOCKET")?;
    }
    let listener = UnixListener::bind(&socket).safe("E_SOCKET")?;
    let _guard = SocketGuard(socket.clone());
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).safe("E_SOCKET")?;
    listener.set_nonblocking(true).safe("E_SOCKET")?;
    let mut active: Option<Active> = None;
    while !stopping() {
        expire(&mut active, timeout);
        match listener.accept() {
            Ok((mut stream, _)) => {
                if wire::configure(&stream).is_err() {
                    continue;
                }
                let frame_deadline = active
                    .as_ref()
                    .map(|a| a.last + timeout)
                    .unwrap_or_else(|| Instant::now() + Duration::from_secs(2))
                    .min(Instant::now() + Duration::from_secs(2));
                let request: Result<Request> = wire::recv_deadline(&mut stream, frame_deadline);
                expire(&mut active, timeout);
                let reply = match request {
                    Ok(request) => match dispatch(p, &mut c, &mut active, &request) {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("{e}");
                            Reply::failure(e)
                        }
                    },
                    Err(e) => Reply::failure(e),
                };
                expire(&mut active, timeout);
                let _ = wire::send(&mut stream, &reply);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err("E_SOCKET"),
        }
    }
    // Drop SQLCipher connection before wiping/unlocking the owning keys.
    drop(active);
    Ok(())
}
fn expire(a: &mut Option<Active>, timeout: Duration) {
    if a.as_ref().is_some_and(|a| a.last.elapsed() >= timeout) {
        *a = None;
    }
}
pub fn call(p: &Paths, request: &Request) -> Result<Reply> {
    let m = fs::symlink_metadata(p.socket()).safe("E_AGENT_UNAVAILABLE")?;
    if !m.file_type().is_socket() || m.uid() != secure::uid() || m.mode() & 0o777 != 0o600 {
        return Err("E_SOCKET");
    }
    let mut s = UnixStream::connect(p.socket()).safe("E_AGENT_UNAVAILABLE")?;
    wire::configure(&s)?;
    if matches!(request.op.as_str(), "unlock" | "init" | "restore") {
        s.set_read_timeout(Some(Duration::from_secs(120)))
            .safe("E_IPC")?;
    }
    wire::send(&mut s, request)?;
    let r: Reply = wire::recv(&mut s)?;
    if r.version != 1 {
        return Err("E_PROTOCOL");
    }
    Ok(r)
}
fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .safe("E_CLOCK")?
        .as_millis()
        .try_into()
        .safe("E_CLOCK")
}
fn dispatch(
    p: &Paths,
    config: &mut Option<Config>,
    active: &mut Option<Active>,
    r: &Request,
) -> Result<Reply> {
    if r.version != 1 {
        return Err("E_PROTOCOL");
    }
    if r.op == "init" {
        if config.is_some() {
            return Err("E_EXISTS");
        }
        profile::init(p, r.headless, &r.password)?;
        *config = Some(Config::read(p)?);
        return Ok(Reply::success("created".into()));
    }
    if r.op == "restore" {
        if active.is_some() {
            return Err("E_BUSY");
        }
        profile::restore(p, &r.password)?;
        *config = Some(Config::read(p)?);
        return Ok(Reply::success(
            "restored: fresh device/peer; remote enrollment is not configured".into(),
        ));
    }
    if r.op == "account-create" || r.op == "account-join" {
        if config.is_some() {
            return Err("E_EXISTS");
        }
        let reply = if r.op == "account-create" {
            let code =
                crate::account::create(p, r.headless, &r.password, &r.server, &r.ca, &r.token)?;
            Reply::success(code.to_string())
        } else {
            crate::account::join(
                p,
                r.headless,
                &r.password,
                &r.server,
                &r.ca,
                &r.token,
                &r.code,
            )?;
            Reply::success("joined".into())
        };
        *config = Some(Config::read(p)?);
        return Ok(reply);
    }
    if r.op == "status" {
        return Ok(Reply::success(
            if active.is_some() {
                "unlocked"
            } else if config.is_none() {
                "uninitialized"
            } else {
                "locked"
            }
            .into(),
        ));
    }
    if r.op == "lock" {
        *active = None;
        return Ok(Reply::success("locked".into()));
    }
    if r.op == "stop" {
        *active = None;
        STOP.store(true, Ordering::Relaxed);
        return Ok(Reply::success("stopped".into()));
    }
    if r.op == "unlock" {
        if active.is_some() {
            return Err("E_ALREADY_UNLOCKED");
        }
        let c = config.as_ref().ok_or("E_PROFILE")?;
        let keys = PinnedKeys::new(profile::unlock(p, c, &r.password)?)?;
        let store = Store::open(
            &p.store(),
            &c.dbkey(&keys),
            c.owner,
            c.device,
            *keys.marker(),
            BUDGET,
        )
        .safe("E_RESTORE_REQUIRED")?;
        store.protect_memory().safe("E_MEMORY")?;
        let mut store = SyncStore::new(store).safe("E_STORE")?;
        let ring = match crate::account::load(p, c, &keys)? {
            Some(account) => account.ring(),
            None => crate::keyring::Ring::default(),
        };
        ring.install(&mut store, keys.amk())?;
        *active = Some(Active {
            store,
            keys,
            ring,
            last: Instant::now(),
            last_trash_check: None,
        });
        return Ok(Reply::success("unlocked".into()));
    }
    if !r.password.is_empty() || !r.token.is_empty() || !r.server.is_empty() || !r.ca.is_empty() {
        return Err("E_PROTOCOL");
    }
    if r.op != "account-confirm" && !r.code.is_empty() {
        return Err("E_PROTOCOL");
    }
    let a = active.as_mut().ok_or("E_LOCKED")?;
    let result = match r.op.as_str() {
        "list" => {
            let mut rows = Vec::new();
            for id in a.store.document_ids(10000).safe("E_STORE")? {
                if let Some(e) = a.store.load(id).safe("E_STORE")? {
                    rows.push(serde_json::json!({"id":crate::hex(&id),"date":e.entry.entry_date().safe("E_DOCUMENT")?,"deleted":e.entry.is_deleted().safe("E_DOCUMENT")?,"needsReview":e.entry.review().safe("E_DOCUMENT")?.is_some(),"revision":e.revision}));
                }
            }
            Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?)
        }
        "add" => {
            let id = crate::uuid()?;
            let mut e = Entry::create(
                id,
                1,
                a.store.replica(),
                BUDGET,
                now_ms()? / 1000,
                &r.date,
                &r.body,
            )
            .safe("E_DOCUMENT")?;
            e.edit_at(now_ms()?, |_| Ok(())).safe("E_DOCUMENT")?;
            let (amk, v) = a.ring.current(a.keys.amk());
            a.store.local_commit(&e, None, amk, v).safe("E_STORE")?;
            Reply::success(crate::hex(&id))
        }
        "notices" => {
            let mut rows = Vec::new();
            for n in a.store.notices().safe("E_STORE")? {
                rows.push(serde_json::json!({
                    "source": crate::hex(&n.source),
                    "copy": n.copy.map(|c| crate::hex(&c)),
                    "oldEpoch": n.old_epoch,
                    "newEpoch": n.new_epoch,
                    "reason": n.reason.map(|r| format!("{r:?}")),
                }));
            }
            Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?)
        }
        "show" | "view" | "revision" | "begin-edit" | "edit" | "rm" | "forget" | "purge" => {
            let id = crate::id(&r.id)?;
            let mut e = a.store.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
            if r.op == "revision" {
                let mut reply = Reply::success(String::new());
                reply.revision = Some(e.revision);
                return Ok(reply);
            }
            if r.op == "show" || r.op == "view" || r.op == "begin-edit" {
                if r.op == "show" {
                    e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                }
                if r.op == "begin-edit" {
                    e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                    if e.entry.is_deleted().safe("E_DOCUMENT")? {
                        return Err("E_DELETED");
                    }
                }
                a.last = Instant::now();
                let mut reply = Reply::success(e.entry.markdown());
                reply.revision = Some(e.revision);
                return Ok(reply);
            }
            if r.revision != Some(e.revision) {
                return Err("E_STALE_REVISION");
            }
            if r.op == "forget" {
                // CONF-08: a new epoch without the old history; synced as an epoch item.
                let (amk, v) = a.ring.current(a.keys.amk());
                a.store
                    .forget_history(id, e.revision, amk, v)
                    .safe("E_STORE")?;
                a.last = Instant::now();
                return Ok(Reply::success("forgotten".into()));
            }
            if r.op == "purge" {
                // CONF-06: explicit empty-trash; only an already deleted record.
                if !e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_NOT_DELETED");
                }
                let (amk, v) = a.ring.current(a.keys.amk());
                a.store
                    .purge(id, e.revision, amk, v, now_ms()? / 1000)
                    .safe("E_STORE")?;
                a.last = Instant::now();
                return Ok(Reply::success("purged".into()));
            }
            if r.op == "edit" {
                if e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_DELETED");
                }
                // Explicit external-editor plaintext export respects encrypted-only.
                e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                if r.body == e.entry.markdown() {
                    return Ok(Reply::success("unchanged".into()));
                }
                e.entry
                    .edit_at(now_ms()?, |e| e.update_markdown(&r.body))
                    .safe("E_DOCUMENT")?;
            } else {
                let stamp = now_ms()?;
                e.entry
                    .edit_at(stamp, |e| e.mark_deleted(stamp / 1000))
                    .safe("E_DOCUMENT")?;
            }
            let (amk, v) = a.ring.current(a.keys.amk());
            a.store
                .local_commit(&e.entry, Some(e.revision), amk, v)
                .safe("E_STORE")?;
            Reply::success("saved".into())
        }
        "account-confirm" => {
            let c = config.as_ref().ok_or("E_PROFILE")?;
            crate::account::confirm(p, c, &a.keys, &r.code)?;
            Reply::success("confirmed".into())
        }
        "sync" | "devices" | "revoke" | "rotate" => {
            let c = config.as_ref().ok_or("E_PROFILE")?;
            let mut account = crate::account::load(p, c, &a.keys)?.ok_or("E_NO_ACCOUNT")?;
            if account.pending_recovery.is_some() {
                return Err("E_NOT_CONFIRMED");
            }
            let mut client = crate::account::client(
                &account.server,
                &account.ca_pem,
                &account.token,
                c.device,
                c.owner,
            )?;
            crate::account::ensure_device_key(p, c, &a.keys, &mut account, &mut client)?;
            a.ring.device_secret = account.device_secret.map(zeroize::Zeroizing::new);
            match r.op.as_str() {
                "sync" => {
                    let summary = crate::sync_engine::Engine {
                        dir: &p.store(),
                        owner: c.owner,
                        store: &mut a.store,
                        amk: a.keys.amk(),
                        ring: &mut a.ring,
                        client: &mut client,
                        now: now_ms()? / 1000,
                        purge_trash: a
                            .last_trash_check
                            .is_none_or(|t| t.elapsed() >= TRASH_CHECK),
                    }
                    .round();
                    if summary.is_ok() {
                        a.last_trash_check = Some(Instant::now());
                    }
                    // Keep versions fetched by this round even when it failed later.
                    if a.ring.changed {
                        account.keys = a.ring.export();
                        crate::account::save(p, c, &a.keys, &account)?;
                        a.ring.changed = false;
                    }
                    let summary = summary.map_err(|e| match e {
                        crate::sync_engine::Failure::Sync(e) => crate::account::sync_error(e),
                        crate::sync_engine::Failure::Crypto => "E_CRYPTO",
                        crate::sync_engine::Failure::Store => "E_STORE",
                        crate::sync_engine::Failure::MissingKey => "E_KEY_MISSING",
                        crate::sync_engine::Failure::RestoreRequired => "E_RESTORE_REQUIRED",
                    })?;
                    Reply::success(serde_json::to_string(&summary).safe("E_PROTOCOL")?)
                }
                "devices" => {
                    // SYNC-12: stale devices are shown, never removed automatically.
                    let me = crate::sync_v1::wire::uuid_string(&c.device);
                    let rows: Vec<_> = client
                        .devices()
                        .map_err(crate::account::sync_error)?
                        .into_iter()
                        .map(|d| {
                            serde_json::json!({
                                "id": d.device_id,
                                "status": d.status,
                                "lastSeenAt": d.last_seen_at,
                                "stale": d.stale,
                                "key": d.public_key.is_some(),
                                "this": d.device_id == me,
                            })
                        })
                        .collect();
                    Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?)
                }
                op => {
                    if op == "revoke" {
                        // CONF-14 + KEY-07: revoke, then rotate so later items
                        // are sealed with a version the revoked device lacks.
                        let target =
                            crate::sync_v1::wire::parse_uuid(&r.id).map_err(|_| "E_DEVICE_ID")?;
                        if target == c.device {
                            return Err("E_REVOKE_SELF");
                        }
                        client.revoke(target).map_err(crate::account::sync_error)?;
                    }
                    let rotation = crate::account::rotate(
                        p,
                        c,
                        &a.keys,
                        &mut account,
                        &mut a.ring,
                        &mut client,
                    )?;
                    a.ring.install(&mut a.store, a.keys.amk())?;
                    Reply::success(serde_json::to_string(&rotation).safe("E_PROTOCOL")?)
                }
            }
        }
        _ => return Err("E_COMMAND"),
    };
    a.last = Instant::now();
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        paths: Paths,
        base: std::path::PathBuf,
        ram: std::path::PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let name = format!("privatale-p3-unit-{}", crate::hex(&crate::uuid().unwrap()));
            let base = std::env::temp_dir().join(&name);
            let ram = std::path::Path::new("/dev/shm").join(name);
            let mut paths = Paths {
                data: base.join("data"),
                vault: base.join("vault"),
                runtime: ram.clone(),
                profile: "test".into(),
            };
            paths.prepare().unwrap();
            Self { paths, base, ram }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
            let _ = std::fs::remove_dir_all(&self.ram);
        }
    }
    #[test]
    fn initialization_restore_and_plaintext_policy_stay_inside_agent_dispatch() {
        // The production agent is a separate process; do not pin the parent
        // Rust test runner's unrelated thread stacks or allocator arenas.
        if std::env::var_os("P3_AGENT_PROBE").is_none() {
            let status=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","agent::tests::initialization_restore_and_plaintext_policy_stay_inside_agent_dispatch","--test-threads=1"])
                .env("P3_AGENT_PROBE","isolated").env("RUST_MIN_STACK","262144")
                // libtest starts this test's thread before harden() can call
                // mallopt(M_ARENA_MAX,1); mirror the production agent's single
                // arena from process start (the real agent hardens first).
                .env("MALLOC_ARENA_MAX","1").status().unwrap();
            assert!(status.success());
            return;
        }
        secure::harden().unwrap();
        allocation::install().unwrap();
        let f = Fixture::new();
        let _lease = f.paths.lease().unwrap();
        let mut cfg = None;
        let mut active = None;
        let mut init = Request::new("init");
        init.headless = true;
        init.password = "synthetic-local-test-passphrase".into();
        let reply = dispatch(&f.paths, &mut cfg, &mut active, &init).unwrap();
        assert_eq!(reply.body, "created");
        assert!(active.is_none());
        let mut unlock = Request::new("unlock");
        unlock.password = init.password.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &unlock).unwrap();
        let a = active.as_mut().unwrap();
        let id = crate::uuid().unwrap();
        let mut e = Entry::create(
            id,
            1,
            a.store.replica(),
            BUDGET,
            1,
            "2026-11-12",
            "synthetic private view",
        )
        .unwrap();
        e.set_privacy(privatale_core::documents::PrivacyFlag::EncryptedOnly, true)
            .unwrap();
        a.store.local_commit(&e, None, a.keys.amk(), 1).unwrap();
        let mut begin = Request::new("begin-edit");
        begin.id = crate::hex(&id);
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin),
            Err("E_ENCRYPTED_ONLY")
        ));
        begin.op = "show".into();
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin),
            Err("E_ENCRYPTED_ONLY")
        ));
        begin.op = "view".into();
        assert!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin)
                .unwrap()
                .ok
        );
        begin.op = "revision".into();
        assert!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin)
                .unwrap()
                .body
                .is_empty()
        );
        let mut wrong = Request::new("status");
        wrong.version = 2;
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &wrong),
            Err("E_PROTOCOL")
        ));
        let old_peer = active.as_ref().unwrap().store.replica().peer_id;
        dispatch(&f.paths, &mut cfg, &mut active, &Request::new("lock")).unwrap();
        assert!(active.is_none());
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin),
            Err("E_LOCKED")
        ));
        let mut restore = Request::new("restore");
        restore.password = init.password.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &restore).unwrap();
        dispatch(&f.paths, &mut cfg, &mut active, &unlock).unwrap();
        assert_ne!(old_peer, active.as_ref().unwrap().store.replica().peer_id);
        active = None;
        assert!(active.is_none());
    }
    #[test]
    fn unsafe_files_and_profile_names_are_refused_without_following_links() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let f = Fixture::new();
        let target = f.paths.vault.join("owned");
        secure::create(&target, b"synthetic").unwrap();
        let link = f.paths.vault.join("link");
        symlink(&target, &link).unwrap();
        assert!(secure::read(&link).is_err());
        assert!(secure::replace(&link, b"replace").is_err());
        let hard = f.paths.vault.join("hard");
        std::fs::hard_link(&target, &hard).unwrap();
        assert!(secure::read(&target).is_err());
        let mut bad = f.paths.clone();
        bad.profile = "../escape".into();
        assert!(bad.prepare().is_err());
        std::fs::set_permissions(&f.paths.vault, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(secure::directory(&f.paths.vault).is_err());
        assert!(secure::tmpfs(std::path::Path::new("/proc")).is_err());
    }
}
