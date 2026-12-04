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
    documents::{AttachmentSpec, Entry, ReviewChoice},
    native_store::{ReleaseRecovery, Store, SyncStore, recover_module_release},
};
use std::{
    fs,
    os::{
        fd::{AsFd, AsRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
mod access;
pub(crate) mod allocation;
mod backup;
pub(crate) use backup::create_backup;
pub(crate) mod contacts;
pub(crate) mod export;
mod finance;
pub(crate) mod link;
mod rebuild;
mod release;
pub(crate) mod tags;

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
    unlock_session: String,
    format_block: Option<&'static str>,
    read_only_handle: bool,
    store: SyncStore,
    keys: PinnedKeys,
    /// AMK versions above 1 and the device envelope key (CONF-13).
    ring: crate::keyring::Ring,
    last: Instant,
    /// When a sync round last purged expired trash (CONF-06).
    last_trash_check: Option<Instant>,
}
use privatale_core::stream_v1::TEST_MODULES;
const TEST_RECORD: &str = "test-record";

// These failures yield no authenticated observation. Local work can use
// the remembered floor. Online operations still return the transport error.
fn format_unavailable(reason: &str) -> bool {
    matches!(
        reason,
        "E_SYNC_OFFLINE"
            | "E_SYNC_UNAVAILABLE"
            | "E_SYNC_AUTH"
            | "E_SYNC_TLS"
            | "E_FORMAT_ENDPOINT"
    )
}

fn refresh_format(p: &Paths, c: &Config, a: &mut Active) -> Result<()> {
    let account = crate::account::load(p, c, &a.keys)?.ok_or("E_NO_ACCOUNT")?;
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
    refresh_format_on(p, c, a, &mut client)
}
fn refresh_format_on<E: crate::sync_v1::client::Exchange>(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    remote: &mut crate::sync_v1::client::Client<E>,
) -> Result<()> {
    if let Err(reason) = crate::account::check_format_on(
        p,
        c,
        &a.keys,
        remote,
        &mut a.ring,
        if a.read_only_handle {
            0
        } else {
            privatale_core::format_v1::CONTACT_LINKS
        },
    ) {
        if !format_unavailable(reason) {
            a.format_block = Some(reason);
        }
        return Err(reason);
    }
    if a.read_only_handle {
        return Err("E_RELOCK");
    }
    a.format_block = None;
    Ok(())
}

fn checked_parent(store: &SyncStore, child: Option<[u8; 16]>, text: &str) -> Result<[u8; 16]> {
    let parent = crate::id(text)?;
    let first = store
        .journal_node(parent)
        .safe("E_STORE")?
        .ok_or("E_NOT_FOUND")?;
    if first.deleted {
        return Err("E_DELETED");
    }
    let Some(child) = child else {
        return Ok(parent);
    };
    let mut next = Some(parent);
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = next {
        if id == child {
            return Err("E_PARENT_CYCLE");
        }
        if !seen.insert(id) {
            break;
        }
        next = if id == parent {
            first.parent
        } else {
            store
                .journal_node(id)
                .safe("E_STORE")?
                .and_then(|n| n.parent)
        };
    }
    Ok(parent)
}

fn module_stream(c: &Config, a: &Active, label: &str) -> Result<[u8; 16]> {
    let stream = privatale_core::stream_v1::module_id(a.keys.amk(), &c.owner, label);
    if let Some(receipt) = a.store.release_receipt(stream).safe("E_STORE")? {
        return Err(if receipt.remaining_manifest.is_some() {
            "E_RELEASE_IN_PROGRESS"
        } else {
            "E_MODULE_RELEASED"
        });
    }
    Ok(stream)
}

fn existing_module_dir(p: &Paths, label: &str) -> Result<std::path::PathBuf> {
    let modules = p.root().join("modules");
    let path = modules.join(label);
    if !path.try_exists().safe("E_PATH")? {
        return Err("E_NOT_FOUND");
    }
    privatale_sync::secure::existing_directory(&modules)?;
    privatale_sync::secure::existing_directory(&path)
}

fn readonly_module(
    p: &Paths,
    c: &Config,
    a: &Active,
    label: &str,
    stream: [u8; 16],
) -> Result<SyncStore> {
    let dir = existing_module_dir(p, label)?;
    SyncStore::open_read_only(
        &dir,
        &c.module_dbkey(&a.keys, label),
        c.owner,
        c.device,
        *a.keys.marker(),
        BUDGET,
        stream,
    )
    .map_err(|e| profile::store_error(e, "E_STORE"))
}

fn add_backlinks(
    row: &mut serde_json::Value,
    fields: &str,
    lookup: impl FnOnce(bool) -> Result<Vec<serde_json::Value>>,
) -> Result<()> {
    let requested = fields.split(',').any(|f| f == "backlinks");
    if fields.is_empty() || requested {
        match lookup(requested) {
            Ok(links) if requested || !links.is_empty() => row["backlinks"] = links.into(),
            Err(error) if requested => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

fn journal_backlinks(
    p: &Paths,
    c: &Config,
    a: &Active,
    id: [u8; 16],
    requested: bool,
) -> Result<Vec<serde_json::Value>> {
    use privatale_core::{
        references::Document,
        stream_v1::{self, JOURNAL},
    };
    let target = Document::new(JOURNAL, id).safe("E_ID")?;
    let rebuild = requested && a.format_block.is_none() && !a.read_only_handle;
    let mut modules = Vec::new();
    for label in stream_v1::modules() {
        let local = match module_stream(c, a, label)
            .and_then(|stream| readonly_module(p, c, a, label, stream))
        {
            Ok(store) => store,
            Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => continue,
            Err(error) => return Err(error),
        };
        if a.store.is_local() || local.sync_selected().safe("E_STORE")? {
            let selected = if rebuild {
                SyncStore::open_for_index(
                    &existing_module_dir(p, label)?,
                    &c.module_dbkey(&a.keys, label),
                    c.owner,
                    c.device,
                    *a.keys.marker(),
                    BUDGET,
                    local.stream_id(),
                )
                .map_err(|e| profile::store_error(e, "E_STORE"))?
            } else {
                local
            };
            modules.push((label, selected));
        }
    }
    let readonly;
    let journal = if !rebuild && !a.read_only_handle {
        readonly = SyncStore::open_read_only(
            &p.store(),
            &c.dbkey(&a.keys),
            c.owner,
            c.device,
            *a.keys.marker(),
            BUDGET,
            c.owner,
        )
        .safe("E_STORE")?;
        &readonly
    } else {
        &a.store
    };
    let stores =
        std::iter::once((JOURNAL, journal)).chain(modules.iter().map(|(label, s)| (*label, s)));
    let mut result = Vec::new();
    for (source, state) in
        privatale_core::native_store::backlinks_across(stores, target, false).safe("E_STORE")?
    {
        let mut item = serde_json::json!({"id":source.to_string()});
        if let Some(state) = state {
            item["state"] = state.as_str().into();
        }
        result.push(item);
    }
    Ok(result)
}

fn journal_view(p: &Paths, c: &Config, a: &Active, mut body: String) -> Result<String> {
    use privatale_core::{documents::links, references::TargetState, stream_v1::JOURNAL};
    use std::{collections::BTreeMap, fmt::Write};
    let mut groups = BTreeMap::new();
    for doc in links::targets(&body) {
        groups
            .entry(doc.module())
            .or_insert_with(Vec::new)
            .push(doc);
    }
    // Open at most one other local store at a time. Never fetch linked content.
    for (label, docs) in groups {
        let local;
        let store = if label == JOURNAL {
            Some(&a.store)
        } else {
            local = match module_stream(c, a, label)
                .and_then(|stream| readonly_module(p, c, a, label, stream))
            {
                Ok(store) => Some(store),
                Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => None,
                Err(error) => return Err(error),
            };
            local.as_ref()
        };
        for doc in docs {
            let state = match store {
                Some(store) => store.reference_state(doc.id()).safe("E_STORE")?,
                None => TargetState::Unknown,
            };
            write!(body, "\n[{}: {}]", doc, state.as_str()).expect("write to String");
        }
    }
    Ok(body)
}

fn module_store(p: &Paths, c: &Config, a: &Active, label: &str, create: bool) -> Result<SyncStore> {
    let stream = module_stream(c, a, label)?;
    if a.format_block.is_some() {
        return readonly_module(p, c, a, label, stream);
    }
    let modules = p.root().join("modules");
    if create || modules.try_exists().safe("E_PATH")? {
        privatale_sync::secure::directory(&modules)?;
    }
    let path = modules.join(label);
    let key = c.module_dbkey(&a.keys, label);
    let existing = path.try_exists().safe("E_PATH")?;
    let raw = if existing {
        let dir = privatale_sync::secure::directory(&path)?;
        Store::open_for_profile(&dir, &key, c.owner, c.device, *a.keys.marker(), BUDGET).map_err(
            |err| match err {
                privatale_core::native_store::Error::ReleaseInProgress => "E_RELEASE_IN_PROGRESS",
                other => profile::store_error(other, "E_RESTORE_REQUIRED"),
            },
        )?
    } else if create {
        Store::create(&path, &key, c.owner, c.device, *a.keys.marker(), BUDGET).safe("E_STORE")?
    } else {
        return Err("E_NOT_FOUND");
    };
    raw.protect_memory().safe("E_MEMORY")?;
    let mut store = SyncStore::for_stream(raw, stream).safe("E_STORE")?;
    // An offline profile has no server copy. Do not accumulate a module queue.
    if a.store.is_local() && !store.keep_local().safe("E_STORE")? {
        return Err("E_STORE");
    }
    if label == privatale_core::stream_v1::FINANCE {
        store
            .migrate_finance_tags(&key, a.keys.amk())
            .map_err(|e| profile::store_error(e, "E_STORE"))?;
    }
    if label == privatale_core::stream_v1::CONTACTS {
        store
            .migrate_contacts(&key, a.keys.amk())
            .map_err(|e| profile::store_error(e, "E_STORE"))?;
        a.ring.install(&mut store, a.keys.amk())?;
        let (key, version) = a.ring.current(a.keys.amk());
        store
            .normalize_contact_links(key, version)
            .safe("E_STORE")?;
    }
    if !existing
        && matches!(
            label,
            privatale_core::stream_v1::FINANCE | privatale_core::stream_v1::CONTACTS
        )
    {
        privatale_core::native_store::discard_migration_backup(&path).safe("E_STORE")?;
    }
    Ok(store)
}

fn sync_module<E: crate::sync_v1::client::Exchange>(
    label: &str,
    p: &Paths,
    c: &Config,
    a: &mut Active,
    client: &mut crate::sync_v1::client::Client<E>,
    now: u64,
) -> Result<Option<crate::sync_engine::Summary>> {
    let module_dir = p.root().join("modules").join(label);

    if !module_dir.try_exists().safe("E_PATH")? {
        // Materialize the inherited catalogue only once this owner has published tags.
        if label != privatale_core::stream_v1::TAGS || !tags::required(p, c, a)? {
            return Ok(None);
        }
        let stream = privatale_core::stream_v1::module_id(a.keys.amk(), &c.owner, label);
        if !client
            .stream_progress()
            .map_err(crate::account::sync_error)?
            .is_some_and(|streams| streams.contains_key(&stream))
        {
            return Ok(None);
        }
        rebuild::enable(label, p, c, a)?;
    }
    let mut store = match module_store(p, c, a, label, false) {
        Err("E_RELEASE_IN_PROGRESS" | "E_MODULE_RELEASED") => {
            return Ok(None);
        }
        other => other?,
    };
    if !store.sync_selected().safe("E_STORE")? {
        return Ok(None);
    }
    refresh_format_on(p, c, a, client)?;
    if client
        .stream_progress()
        .map_err(crate::account::sync_error)?
        .is_none()
    {
        return Err("E_MODULES_UNSUPPORTED");
    }
    let dir = module_dir;
    let id = store.stream_id();
    let media = crate::media::Media::open(&dir)?;
    client.select_stream(Some(id));
    let result = crate::sync_engine::Engine {
        dir: &dir,
        owner: c.owner,
        store: &mut store,
        amk: a.keys.amk(),
        ring: &mut a.ring,
        client,
        now,
        purge_trash: true,
        media: Some(&media),
    }
    .round()
    .map_err(|e| match e {
        crate::sync_engine::Failure::Sync(e) => crate::account::sync_error(e),
        crate::sync_engine::Failure::RestoreRequired => "E_RESTORE_REQUIRED",
        crate::sync_engine::Failure::MigrationBackup => "E_MIGRATION_BACKUP",
        _ => "E_MODULE_SYNC",
    });
    client.select_stream(None);
    let summary = result?;
    if label == privatale_core::stream_v1::CONTACTS {
        let (key, version) = a.ring.current(a.keys.amk());
        store
            .normalize_contact_links(key, version)
            .safe("E_STORE")?;
    }
    if label == privatale_core::stream_v1::FINANCE {
        tags::migrate(p, c, a, Some(&mut store))?;
    }
    if label == privatale_core::stream_v1::TAGS {
        let (key, version) = a.ring.current(a.keys.amk());
        tags::reconcile(&mut store, key, version)?;
    }
    Ok(Some(summary))
}

fn finish_module(
    label: &str,
    p: &Paths,
    c: &Config,
    keys: &PinnedKeys,
    main: &mut SyncStore,
) -> Result<release::Outcome> {
    release::Module {
        dir: &p.root().join("modules").join(label),
        key: &c.module_dbkey(keys, label),
        owner: c.owner,
        device: c.device,
        marker: *keys.marker(),
        stream: privatale_core::stream_v1::module_id(keys.amk(), &c.owner, label),
    }
    .finish(main, |_| {})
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
    // Every allocation is locked (MCL_FUTURE): refuse to start rather than
    // abort halfway through a write when the limit is too low.
    secure::memlock_budget()?;
    // Process-local, before every SQLite use, including profile init/restore.
    allocation::install()?;
    signals()?;
    let _lease = p.lease()?;
    let initial = link::effective(p)?;
    let mut c = if initial.config().exists() {
        Some(Config::read(&initial)?)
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
                let request = wire::recv_deadline::<Request>(&mut stream, frame_deadline);
                expire(&mut active, timeout);
                let reply = match request {
                    Ok((request, fd)) => match if matches!(
                        request.op.as_str(),
                        "account-link" | "account-link-confirm"
                    ) && request.version == 1
                        && fd.is_none()
                    {
                        let outcome = link::run(p, &mut c, &mut active, &request);
                        // rename may succeed even when syncing its parent reports an error.
                        if outcome.is_err() {
                            c = link::effective(p)
                                .and_then(|target| Config::read(&target))
                                .ok();
                        }
                        outcome
                    } else if request.op == "backup-create" && request.version == 1 {
                        link::effective(p).and_then(|target| {
                            if let Some(reason) = active.as_ref().and_then(|a| a.format_block) {
                                return Err(reason);
                            }
                            backup::serve(
                                &target,
                                c.as_ref().ok_or("E_PROFILE")?,
                                active.as_mut().ok_or("E_LOCKED")?,
                                &request,
                                fd,
                                &mut stream,
                            )
                        })
                    } else if matches!(request.op.as_str(), "sync" | "scheduled-sync")
                        && request.version == 1
                    {
                        let scheduled = request.op == "scheduled-sync";
                        let guard = match fd {
                            Some(fd) => secure::Lease::accept(&p.sync_lock(), fd.into()),
                            None => secure::Lease::take(&p.sync_lock()),
                        };
                        match guard {
                            Ok(_guard)
                                if scheduled
                                    && SyncStore::scheduled_waits(
                                        active.as_ref().map(|a| &a.store),
                                    ) =>
                            {
                                Ok(Reply::success("waiting".into()))
                            }
                            Ok(_guard) => {
                                let last = active.as_ref().map(|a| a.last);
                                let mut request = request;
                                request.op = "sync".into();
                                request.choice = match (scheduled, request.choice.as_str()) {
                                    (true, "") => "scheduled".into(),
                                    (true, "contacts") => "scheduled-contacts".into(),
                                    _ => request.choice.clone(),
                                };
                                let result = link::effective(p).and_then(|target| {
                                    dispatch(&target, &mut c, &mut active, &request, None)
                                });
                                if scheduled && let (Some(last), Some(a)) = (last, active.as_mut())
                                {
                                    a.last = last;
                                }
                                result
                            }
                            Err("E_BUSY") => Ok(Reply::success("running".into())),
                            Err(code) => Err(code),
                        }
                    } else if matches!(
                        request.op.as_str(),
                        "doctor" | "doctor-preview" | "doctor-deep"
                    ) && request.version == 1
                        && fd.is_none()
                    {
                        doctor(p, c.as_ref(), active.as_ref(), &request)
                    } else {
                        link::effective(p).and_then(|target| {
                            let reply = dispatch(&target, &mut c, &mut active, &request, fd)?;
                            if request.op == "unlock"
                                && let Err(error) = link::retire_offline(p, &target)
                            {
                                active = None;
                                return Err(error);
                            }
                            Ok(reply)
                        })
                    } {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("{e}");
                            Reply::failure(if e == "E_SYNC_OFFLINE" {
                                "E_SYNC_UNAVAILABLE"
                            } else {
                                e
                            })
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
    call_with(p, request, None)
}
/// Like [`call`], passing `fd` with the request (attachment files, CONF-12).
pub fn call_with_fd(p: &Paths, request: &Request, fd: std::os::fd::BorrowedFd) -> Result<Reply> {
    call_with(p, request, Some(fd))
}
fn connect(p: &Paths) -> Result<UnixStream> {
    let m = fs::symlink_metadata(p.socket()).safe("E_AGENT_UNAVAILABLE")?;
    if !m.file_type().is_socket() || m.uid() != secure::uid() || m.mode() & 0o777 != 0o600 {
        return Err("E_SOCKET");
    }
    let s = UnixStream::connect(p.socket()).safe("E_AGENT_UNAVAILABLE")?;
    wire::configure(&s)?;
    Ok(s)
}
fn call_with(p: &Paths, request: &Request, fd: Option<std::os::fd::BorrowedFd>) -> Result<Reply> {
    let mut s = connect(p)?;
    // The single-threaded agent answers when done. Only the liveness probe
    // keeps the 2 s frame timeout; a loaded machine must not fail an edit.
    // Network rounds and whole-file encryption take as long as they take.
    let wait = match request.op.as_str() {
        "status" => None,
        "sync"
        | "scheduled-sync"
        | "devices"
        | "revoke"
        | "rotate"
        | "account-link"
        | "account-link-confirm"
        | "attachment-add"
        | "attachment-get"
        | "export-json"
        | "doctor-deep"
        | "resolve-sync-review" => Some(3600),
        _ => Some(120),
    };
    if let Some(seconds) = wait {
        s.set_read_timeout(Some(Duration::from_secs(seconds)))
            .safe("E_IPC")?;
    }
    match fd {
        Some(fd) => wire::send_with_fd(&mut s, request, fd)?,
        None => wire::send(&mut s, request)?,
    }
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
fn deep_doctor(p: &Paths, c: &Config, a: &Active) -> Result<Reply> {
    use privatale_core::native_store::{Error as StoreError, IntegrityStatus, database_integrity};
    use serde_json::json;
    let mut modules = serde_json::Map::new();
    for label in privatale_core::stream_v1::document_modules() {
        let journal = label == privatale_core::stream_v1::JOURNAL;
        let (root, dir, key, stream) = if journal {
            (p.root(), p.store(), c.dbkey(&a.keys), c.owner)
        } else {
            let dir = match existing_module_dir(p, label) {
                Ok(dir) => dir,
                Err("E_NOT_FOUND") => continue,
                Err(_) => {
                    modules.insert(label.to_owned(), json!({"status":"store_unreadable"}));
                    continue;
                }
            };
            (
                dir.clone(),
                dir,
                c.module_dbkey(&a.keys, label),
                privatale_core::stream_v1::module_id(a.keys.amk(), &c.owner, label),
            )
        };
        let pages = database_integrity(&dir, &key);
        let mut row = json!({"databases":pages});
        let status = if pages.iter().any(|db| {
            !matches!(
                db.integrity_check,
                IntegrityStatus::Ok | IntegrityStatus::SearchRebuild
            ) || db.cipher_integrity_check == IntegrityStatus::Failed
        }) {
            "database_failed"
        } else {
            let result = (|| -> Result<_> {
                let mut module;
                let store = if journal && !a.read_only_handle {
                    &a.store
                } else {
                    module = SyncStore::open_read_only(
                        &dir,
                        &key,
                        c.owner,
                        c.device,
                        *a.keys.marker(),
                        BUDGET,
                        stream,
                    )
                    .safe("E_STORE")?;
                    a.ring.install(&mut module, a.keys.amk())?;
                    &module
                };
                let media = crate::media::Media::existing(&root)?;
                let inventory = media
                    .as_ref()
                    .map(|m| m.completed_blobs())
                    .transpose()?
                    .unwrap_or_default();
                Ok(
                    store.deep_report(label, &dir, inventory, |doc, blob| match &media {
                        Some(media) => media
                            .open_backup_blob(doc, blob)
                            .map_err(|_| StoreError::Io),
                        None => Ok(None),
                    }),
                )
            })();
            match result {
                Ok(report) => {
                    let ok = report.counts.is_empty();
                    row["checks"] = json!(report);
                    if ok { "ok" } else { "findings" }
                }
                Err(code) => code,
            }
        };
        row["status"] = json!(status);
        modules.insert(label.to_owned(), row);
    }
    Ok(Reply::success(
        json!({"status":"checked","modules":modules}).to_string(),
    ))
}
fn doctor(
    p: &Paths,
    config: Option<&Config>,
    active: Option<&Active>,
    r: &Request,
) -> Result<Reply> {
    if r.op == "doctor-deep" {
        let (Some(a), Some(c)) = (active, config) else {
            return Ok(Reply::success(
                serde_json::json!({"status":"unchecked"}).to_string(),
            ));
        };
        return deep_doctor(&link::effective(p)?, c, a);
    }
    if r.op == "doctor-preview" {
        return Ok(Reply::success(
            active
                .ok_or("E_LOCKED")?
                .store
                .diagnostic_preview()
                .safe("E_NOT_FOUND")?,
        ));
    }
    let started = Instant::now();
    let backend = match config {
        None => "unchecked",
        Some(c) if c.headless => "headless",
        Some(_) => crate::secret_service::readiness(),
    };
    let mut report = serde_json::json!({"agent": if active.is_some() {"unlocked"} else if config.is_some() {"locked"} else {"uninitialized"},
        "keyStore":backend,"agentMemlock":secure::inspect_memlock()});
    report["migrationBackup"] = if config.is_some() {
        match link::effective(p) {
            Ok(target) => profile::migration_backup_status(Some(&target)),
            Err(_) => serde_json::json!({"status":"E_MIGRATION_BACKUP"}),
        }
    } else {
        profile::migration_backup_status(None)
    };
    if let Some(a) = active
        && let Some(reason) = a.format_block
    {
        report["formatBlock"] = reason.into();
        if a.read_only_handle {
            // The read-only handle does not open the mailbox, so the paired
            // database health checks below cannot produce a meaningful result.
            report["sqlcipher"] = "unchecked".into();
            report["schema"] = "unchecked".into();
            return Ok(Reply::success(report.to_string()));
        }
    }
    if let Some(a) = active {
        let (protected, schema, queued) = a.store.diagnostic_checks();
        let protection = if protected { "ok" } else { "E_SQLCIPHER" };
        let version = if schema { "ok" } else { "E_SCHEMA" };
        report["sqlcipher"] = protection.into();
        report["schema"] = version.into();
        report["journalQueued"] = queued.into();
        if r.choice == "log" && a.format_block.is_none() {
            let log = serde_json::json!([{"phase":"storage","durationMs":started.elapsed().as_millis() as u64,"code":if !protected {protection}else{version}}]);
            if a.store.save_diagnostic(&log.to_string()).is_ok() {
                report["log"] = "saved".into()
            }
        }
    }
    Ok(Reply::success(report.to_string()))
}
fn dispatch(
    p: &Paths,
    config: &mut Option<Config>,
    active: &mut Option<Active>,
    r: &Request,
    fd: Option<OwnedFd>,
) -> Result<Reply> {
    if r.version != 1 {
        return Err("E_PROTOCOL");
    }
    // Refuse descriptors for operations without a destination or input file.
    if fd.is_some()
        && !matches!(
            r.op.as_str(),
            "attachment-add" | "attachment-get" | "export-json"
        )
    {
        return Err("E_PROTOCOL");
    }
    if let Some(reason) = active.as_ref().and_then(|a| a.format_block)
        && !(r.op == "account-takeover" && matches!(reason, "E_SYNC_AUTH" | "E_SYNC_DEVICE"))
        && !matches!(
            r.op.as_str(),
            "sync"
                | "tags"
                | "contacts"
                | "finance"
                | "test-record-show"
                | "status"
                | "status-json"
                | "list"
                | "calendar"
                | "show"
                | "show-json"
                | "view"
                | "revision"
                | "lock"
                | "stop"
        )
    {
        return Err(reason);
    }
    if r.op == "export-json" {
        let a = active.as_mut().ok_or("E_LOCKED")?;
        let reply = export::write(p, config.as_ref().ok_or("E_PROFILE")?, a, r, fd)?;
        a.last = Instant::now();
        return Ok(reply);
    }
    if r.op.starts_with("attachment-") {
        let a = active.as_mut().ok_or("E_LOCKED")?;
        let c = config.as_ref().ok_or("E_PROFILE")?;
        if !r.password.is_empty()
            || !r.token.is_empty()
            || !r.server.is_empty()
            || !r.ca.is_empty()
            || !r.code.is_empty()
        {
            return Err("E_PROTOCOL");
        }
        let reply = attachment(p, c, a, r, fd)?;
        a.last = Instant::now();
        return Ok(reply);
    }
    if r.op == "init" {
        if config.is_some() {
            return Err("E_EXISTS");
        }
        let code = profile::init(p, r.headless, &r.password)?;
        *config = Some(Config::read(p)?);
        return Ok(Reply::success(code.to_string()));
    }
    if matches!(r.op.as_str(), "restore" | "restore-with-code") {
        if active.is_some() {
            return Err("E_BUSY");
        }
        if r.op == "restore-with-code" {
            profile::restore_with_code(p, &r.password, &r.code)?;
        } else {
            profile::restore(p, &r.password)?;
        }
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
    if matches!(r.op.as_str(), "profile-confirm" | "profile-verify-recovery") {
        let a = active.as_ref().ok_or("E_LOCKED")?;
        let c = config.as_ref().ok_or("E_PROFILE")?;
        if r.op == "profile-confirm" {
            profile::confirm(p, c, &a.keys, &r.code)?;
            return Ok(Reply::success("confirmed".into()));
        }
        profile::verify_recovery(p, c, &a.keys, &r.code)?;
        return Ok(Reply::success("verified".into()));
    }
    if r.op == "profile-add-recovery" {
        let a = active.as_ref().ok_or("E_LOCKED")?;
        let c = config.as_ref().ok_or("E_PROFILE")?;
        profile::add_recovery(p, c, &a.keys, &r.code)?;
        return Ok(Reply::success("recovery added".into()));
    }
    if r.op == "status-json" {
        let mut row = serde_json::json!({"status":if active.is_some(){"unlocked"}else if config.is_none(){"uninitialized"}else{"locked"}});
        row["migrationBackup"] = profile::migration_backup_status(config.as_ref().map(|_| p));
        if let (Some(a), Some(c)) = (active.as_ref(), config.as_ref()) {
            row["recoveryMissing"] = profile::recovery_missing(p, c, &a.keys)?.into();
            let last = profile::last_backup(p, c, &a.keys)?;
            row["lastBackupAt"] = last.as_ref().map(|r| r.created_at).into();
            row["lastBackupId"] = last.map(|r| crate::hex(&r.id)).into();
        }
        return Ok(Reply::success(row.to_string()));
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
        let account = crate::account::load(p, c, &keys)?;
        let known = profile::format_floor(p, c, &keys)?;
        let check = match &account {
            Some(account) => match crate::account::check_format(p, c, &keys, account, 0) {
                Err(reason) if format_unavailable(reason) => {
                    privatale_sync::account_format::writable(known)
                }
                result => result,
            },
            None => privatale_sync::account_format::writable(known),
        };
        if let Err(reason) = check {
            let store = SyncStore::open_read_only(
                &p.store(),
                &c.dbkey(&keys),
                c.owner,
                c.device,
                *keys.marker(),
                BUDGET,
                c.owner,
            )
            .map_err(|e| profile::store_error(e, "E_STORE"))?;
            *active = Some(Active {
                unlock_session: crate::hex(&crate::uuid()?),
                store,
                keys,
                ring: account
                    .as_ref()
                    .map(|account| account.ring())
                    .unwrap_or_default(),
                format_block: Some(reason),
                read_only_handle: true,
                last: Instant::now(),
                last_trash_check: None,
            });
            return Ok(Reply::success(format!("unlocked (read-only, {reason})")));
        }
        let store = Store::open_for_profile(
            &p.store(),
            &c.dbkey(&keys),
            c.owner,
            c.device,
            *keys.marker(),
            BUDGET,
        )
        .map_err(|error| profile::store_error(error, "E_RESTORE_REQUIRED"))?;
        store.protect_memory().safe("E_MEMORY")?;
        let mut store = SyncStore::new(store).safe("E_STORE")?;
        let ring = match &account {
            Some(account) => {
                store.mark_account().safe("E_STORE")?;
                account.ring()
            }
            None => {
                // No account: nothing waits for a server, so the queue limit
                // must not stop local work. A store that has ever synced
                // declines and keeps queuing.
                store.keep_local().safe("E_STORE")?;
                crate::keyring::Ring::default()
            }
        };
        if store.is_local() && p.root().join("media").try_exists().safe("E_PATH")? {
            let media = crate::media::Media::open(&p.root())?;
            for doc in media.retired(&store)? {
                media.discard_retired_local(doc)?;
            }
        }
        ring.install(&mut store, keys.amk())?;
        store
            .migrate_journal(&c.dbkey(&keys), keys.amk())
            .map_err(|e| profile::store_error(e, "E_STORE"))?;
        let mut status = String::from("unlocked");
        for label in privatale_core::stream_v1::modules() {
            let module = release::Module {
                dir: &p.root().join("modules").join(label),
                key: &c.module_dbkey(&keys, label),
                owner: c.owner,
                device: c.device,
                marker: *keys.marker(),
                stream: privatale_core::stream_v1::module_id(keys.amk(), &c.owner, label),
            };
            let message = match module.finish(&mut store, |_| {}) {
                Ok(release::Outcome::Unmarked) => {
                    if module.finish_profile_open().is_ok() {
                        continue;
                    }
                    "migration backup cleanup unavailable"
                }
                Ok(release::Outcome::Released) => "released",
                Ok(release::Outcome::Cancelled) => "release cancelled",
                Err(_) => "release recovery unavailable",
            };
            status.push_str(&format!("; {label} {message}"));
        }
        let mut unlocked = Active {
            unlock_session: crate::hex(&crate::uuid()?),
            format_block: None,
            read_only_handle: false,
            store,
            keys,
            ring,
            last: Instant::now(),
            last_trash_check: None,
        };
        let journal_done = tags::migrate(p, c, &mut unlocked, None)?;
        if !journal_done {
            status.push_str("; pending tag migration");
        }
        for label in [
            privatale_core::stream_v1::FINANCE,
            privatale_core::stream_v1::CONTACTS,
        ] {
            let result = module_store(p, c, &unlocked, label, false).and_then(|mut module| {
                if label == privatale_core::stream_v1::FINANCE {
                    tags::migrate(p, c, &mut unlocked, Some(&mut module))
                } else {
                    Ok(true)
                }
            });
            match result {
                Ok(true) | Err("E_NOT_FOUND" | "E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => (),
                Ok(false) => status.push_str("; finance pending tag migration"),
                Err(code) => status.push_str(&format!("; {label} unavailable ({code})")),
            }
        }
        let required = privatale_core::format_v1::CONTACT_LINKS;
        let mut format_block = None;
        if let Some(account) = &account {
            // An offline account retains its last server observation. Its
            // migrated layout requests publication again before the next push.
            if account.pending_recovery.is_none()
                && profile::format_floor(p, c, &unlocked.keys)? < required
                && let Err(e) =
                    crate::account::check_format(p, c, &unlocked.keys, account, required)
                && !format_unavailable(e)
            {
                format_block = Some(e);
            }
        } else {
            profile::remember_floor(p, c, &unlocked.keys, required)?;
        }
        if let Some(reason) = format_block {
            drop(unlocked.store);
            unlocked.store = SyncStore::open_read_only(
                &p.store(),
                &c.dbkey(&unlocked.keys),
                c.owner,
                c.device,
                *unlocked.keys.marker(),
                BUDGET,
                c.owner,
            )
            .map_err(|e| profile::store_error(e, "E_STORE"))?;
            unlocked.read_only_handle = true;
            status.push_str(&format!("; read-only ({reason})"));
        } else if journal_done {
            unlocked
                .store
                .finish_profile_open()
                .map_err(|error| profile::store_error(error, "E_STORE"))?;
        }
        unlocked.format_block = format_block;
        *active = Some(unlocked);
        return Ok(Reply::success(status));
    }
    if !r.password.is_empty()
        || (!r.token.is_empty() && r.op != "account-takeover")
        || !r.server.is_empty()
        || !r.ca.is_empty()
    {
        return Err("E_PROTOCOL");
    }
    if r.op != "account-confirm" && !r.code.is_empty() {
        return Err("E_PROTOCOL");
    }
    let a = active.as_mut().ok_or("E_LOCKED")?;
    if matches!(
        r.op.as_str(),
        "add" | "mcp" | "move" | "edit" | "edit-replace" | "edit-date" | "begin-edit" | "begin-new"
    ) && profile::confirmed(p, config.as_ref().ok_or("E_PROFILE")?, &a.keys)? == Some(false)
    {
        return Err("E_PROFILE_CONFIRM_REQUIRED");
    }
    if r.op == "begin-new" {
        if let Some(parent) = &r.parent {
            checked_parent(&a.store, None, parent)?;
        }
        return Ok(Reply::success(String::new()));
    }
    let label = if r.module.is_empty() {
        TEST_RECORD
    } else if r.op.starts_with("test-record-") && TEST_MODULES.contains(&r.module.as_str()) {
        &r.module
    } else {
        return Err("E_PROTOCOL");
    };
    let result = match r.op.as_str() {
        "mcp" => access::execute(p, config.as_ref().ok_or("E_PROFILE")?, a, r)?,
        "journal-enable" | "journal-disable" => {
            if a.store.is_local() {
                return Err("E_NO_ACCOUNT");
            }
            let selected = r.op == "journal-enable";
            if selected {
                tags::select_dependency(p, config.as_ref().ok_or("E_PROFILE")?, a)?;
            }
            a.store.set_sync_selected(selected).safe("E_STORE")?;
            Reply::success(if selected { "enabled" } else { "disabled" }.into())
        }
        "contacts" | "contacts-restore-revision" => {
            contacts::execute(p, config.as_ref().ok_or("E_PROFILE")?, a, r)?
        }
        "tags" => tags::execute(p, config.as_ref().ok_or("E_PROFILE")?, a, r)?,
        "finance" => finance::execute(p, config.as_ref().ok_or("E_PROFILE")?, a, r)?,
        "search" => {
            use privatale_core::documents::query::{Predicate, Query};
            let ids = match r.choice.as_str() {
                "" => a.store.search_journal(&r.body),
                "query" => {
                    let query = Query::parse(&r.body).map_err(|_| "E_QUERY")?;
                    let catalog = if query
                        .0
                        .iter()
                        .any(|term| matches!(term.predicate, Predicate::Tag(_)))
                    {
                        tags::local_catalog(p, config.as_ref().ok_or("E_PROFILE")?, a)?
                    } else {
                        None
                    };
                    a.store.search_query(&query, catalog.as_ref())
                }
                _ => return Err("E_USAGE"),
            }
            .safe("E_STORE")?;
            Reply::success(
                serde_json::json!({"ids":ids.iter().map(|id|crate::hex(id)).collect::<Vec<_>>()})
                    .to_string(),
            )
        }
        "calendar" => {
            let query: crate::calendar::Calendar = serde_json::from_str(&r.body).safe("E_USAGE")?;
            let filter = query
                .tag
                .as_deref()
                .map(|name| tags::filter(p, config.as_ref().ok_or("E_PROFILE")?, a, name))
                .transpose()?;
            Reply::success(query.page(&a.store, filter.as_ref())?)
        }
        "trash-list" => {
            let query: crate::calendar::Calendar = serde_json::from_str(&r.body).safe("E_USAGE")?;
            let filter = query
                .tag
                .as_deref()
                .map(|name| tags::filter(p, config.as_ref().ok_or("E_PROFILE")?, a, name))
                .transpose()?;
            Reply::success(query.trash_page(&a.store, !a.store.is_local(), filter.as_ref())?)
        }
        "trash-revision" | "trash-restore" => {
            let mut saved = recoverable_entry(&a.store, crate::id(&r.id)?)?;
            if r.op == "trash-revision" {
                return Ok(restore_revision(&saved));
            }
            let key = a.ring.current(a.keys.amk());
            restore_entry(&mut a.store, &mut saved, r.revision, key)?;
            Reply::success("restored".into())
        }
        "list" => {
            let mut rows = Vec::new();
            let mut after = None;
            loop {
                let keys = a
                    .store
                    .journal_date_page(after.as_ref(), None, None, Some(false), false)
                    .safe("E_STORE")?;
                let Some(last) = keys.last().cloned() else {
                    break;
                };
                after = Some(last);
                for (_, _, _, id) in keys {
                    if rows.len() == 10000 {
                        return Err("E_STORE");
                    }
                    if let Some(e) = a.store.load(id).safe("E_STORE")? {
                        rows.push(journal_metadata(&crate::hex(&id), &e)?);
                    }
                }
            }
            Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?)
        }
        "test-record-add"
        | "test-record-add-with-file"
        | "test-record-open-contact"
        | "test-record-show"
        | "test-record-edit"
        | "test-record-disable" => {
            let c = config.as_ref().ok_or("E_PROFILE")?;
            let mut module = module_store(
                p,
                c,
                a,
                label,
                matches!(
                    r.op.as_str(),
                    "test-record-add" | "test-record-add-with-file"
                ),
            )?;
            match r.op.as_str() {
                "test-record-disable" => {
                    module.set_sync_selected(false).safe("E_STORE")?;
                    a.last = Instant::now();
                    return Ok(Reply::success("disabled".into()));
                }
                "test-record-open-contact" => {
                    let saved = module
                        .load(crate::id(&r.id)?)
                        .safe("E_STORE")?
                        .ok_or("E_NOT_FOUND")?;
                    saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                    if saved.entry.is_deleted().safe("E_DOCUMENT")? {
                        return Err("E_DELETED");
                    }
                    let id = saved
                        .entry
                        .module_values()
                        .safe("E_DOCUMENT")?
                        .remove("contact")
                        .ok_or("E_NOT_FOUND")?;
                    crate::id(&id)?;
                    let result = match module_store(
                        p,
                        c,
                        a,
                        privatale_core::stream_v1::CONTACTS,
                        false,
                    ) {
                        Err("E_NOT_FOUND") => serde_json::json!({"status":"not-enabled"}),
                        Err("E_MODULE_RELEASED" | "E_RELEASE_IN_PROGRESS") => {
                            serde_json::json!({"status":"disabled"})
                        }
                        Err(code) => return Err(code),
                        Ok(store) if !store.sync_selected().safe("E_STORE")? => {
                            serde_json::json!({"status":"disabled"})
                        }
                        Ok(store) => {
                            let state = contacts::target_status(&store, &id)?;
                            if state == "available" {
                                let target = store
                                    .load(crate::id(&id)?)
                                    .safe("E_STORE")?
                                    .ok_or("E_NOT_FOUND")?;
                                serde_json::json!({"status":state,"contact":contacts::view(&store,&id,&target.entry)?})
                            } else {
                                serde_json::json!({"status":state})
                            }
                        }
                    };
                    a.last = Instant::now();
                    return Ok(Reply::success(result.to_string()));
                }
                "test-record-show" => {
                    let saved = module
                        .load(crate::id(&r.id)?)
                        .safe("E_STORE")?
                        .ok_or("E_NOT_FOUND")?;
                    saved.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                    a.last = Instant::now();
                    let body = serde_json::json!({
                        "revision": saved.revision,
                        "body": saved.entry.markdown(),
                    });
                    return Ok(Reply::success(body.to_string()));
                }
                "test-record-edit" => {
                    let id = crate::id(&r.id)?;
                    let mut saved = module.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
                    if saved.entry.is_deleted().safe("E_DOCUMENT")? {
                        return Err("E_DELETED");
                    }
                    if Some(saved.revision) != r.revision {
                        return Err("E_STALE_REVISION");
                    }
                    if saved.entry.markdown() == r.body {
                        return Ok(Reply::success("unchanged".into()));
                    }
                    saved
                        .entry
                        .edit_at(now_ms()?, |e| e.update_markdown(&r.body))
                        .safe("E_DOCUMENT")?;
                    let (amk, v) = a.ring.current(a.keys.amk());
                    a.ring.install(&mut module, a.keys.amk())?;
                    module
                        .local_commit(&saved.entry, Some(saved.revision), amk, v)
                        .safe("E_STORE")?;
                    a.last = Instant::now();
                    return Ok(Reply::success(crate::hex(&id)));
                }
                _ => {}
            }
            let id = crate::uuid()?;
            if !privatale_core::documents::valid_date(&r.date) {
                return Err("E_DOCUMENT");
            }
            let mut entry = Entry::create(
                id,
                1,
                module.replica(),
                BUDGET,
                now_ms()? / 1000,
                &r.date,
                "test-record",
            )
            .safe("E_DOCUMENT")?;
            if !r.choice.is_empty() {
                crate::id(&r.choice)?;
                entry
                    .append_module_values(&[("contact", &r.choice)])
                    .safe("E_DOCUMENT")?;
            }
            let (amk, v) = a.ring.current(a.keys.amk());
            a.ring.install(&mut module, a.keys.amk())?;
            if r.op == "test-record-add-with-file" {
                let media = crate::media::Media::open(&p.root().join("modules").join(label))?;
                let bytes = b"test-record attachment";
                let attachment = crate::uuid()?;
                let stamp = now_ms()?;
                let sealed = media.seal(c.owner, id, &mut bytes.as_slice(), bytes.len() as u64)?;
                let spec = AttachmentSpec {
                    id: attachment,
                    blob_id: sealed.blob_id,
                    mime: "application/octet-stream".into(),
                    size: bytes.len() as u64,
                    created_at: stamp / 1000,
                    caption: String::new(),
                    file_key: sealed.file_key,
                };
                if let Err(err) = entry
                    .edit_at(stamp, |e| e.add_attachment(&spec))
                    .map_err(attachment_error)
                    .and_then(|_| module.local_commit(&entry, None, amk, v).safe("E_STORE"))
                {
                    media.discard(id, sealed.blob_id);
                    return Err(err);
                }
            } else {
                module.local_commit(&entry, None, amk, v).safe("E_STORE")?;
            }
            Reply::success(crate::hex(&id))
        }
        "add" => {
            privatale_core::documents::dates::interval(&r.date).safe("E_DATE")?;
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
            if let Some(parent) = &r.parent {
                let parent = checked_parent(&a.store, None, parent)?;
                e.set_journal_parent(Some(parent)).safe("E_DOCUMENT")?;
            }
            if !r.choice.is_empty() {
                tags::set_named(p, config.as_ref().ok_or("E_PROFILE")?, a, &mut e, &r.choice)?;
            }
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
        "sync-waiting" => {
            let (records, reasons) = a.store.waiting_counts().safe("E_STORE")?;
            Reply::success(serde_json::json!({"records":records,"byReason":reasons}).to_string())
        }
        "abandon-waiting" => {
            a.store.abandon_waiting(crate::id(&r.id)?).safe("E_STORE")?;
            Reply::success(String::new())
        }
        "sync-reviews" => {
            let rows: Vec<_> = a
                .store
                .sync_reviews()
                .safe("E_STORE")?
                .iter()
                .map(|r| {
                    serde_json::json!({
                        "source": crate::hex(&r.document), "revision": r.revision,
                        "sequence": if r.sequence > (1_u64 << 53) - 1 {
                            serde_json::json!(r.sequence.to_string())
                        } else { serde_json::json!(r.sequence) }, "purge": r.purge,
                    })
                })
                .collect();
            Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?)
        }
        "resolve-sync-review" => {
            use crate::media::{Media, ReviewAction};
            use privatale_core::native_store::AttachmentOmission;
            let c = config.as_ref().ok_or("E_PROFILE")?;
            let id = crate::id(&r.id)?;
            let choice = match r.choice.as_str() {
                "accept-remote" => ReviewAction::AcceptRemote,
                "keep-copy" => ReviewAction::KeepCopy,
                "keep-copy-without-unreadable" => ReviewAction::KeepCopyWithoutUnreadable,
                _ => return Err("E_PROTOCOL"),
            };
            let review = a
                .store
                .sync_review(id)
                .safe("E_STORE")?
                .filter(|selected| {
                    r.revision == Some(selected.revision) && r.sequence == Some(selected.sequence)
                })
                .ok_or("E_STALE_REVISION")?;
            let now = now_ms()? / 1000;
            let result = Media::open(&p.root())?.resolve_review(
                &mut a.store,
                c.owner,
                review,
                choice,
                a.ring.current(a.keys.amk()),
                now,
            )?;
            a.last = Instant::now();
            let omitted: Vec<_> = result
                .omitted_attachments
                .iter()
                .map(|a| {
                    let reason = match a.reason {
                        AttachmentOmission::Missing => "missing",
                        AttachmentOmission::Corrupt => "corrupt",
                    };
                    serde_json::json!({ "id": crate::hex(&a.id), "reason": reason })
                })
                .collect();
            let body = serde_json::json!({
                "copy": result.copy.map(|id| crate::hex(&id)),
                "missingAttachments": result.missing_attachments,
                "omittedAttachments": omitted,
                "followersDeferred": result.followers_deferred,
            });
            Reply::success(serde_json::to_string(&body).safe("E_PROTOCOL")?)
        }
        "show-json"
        | "show"
        | "view"
        | "revision"
        | "begin-edit"
        | "edit"
        | "edit-replace"
        | "edit-date"
        | "move"
        | "rm"
        | "forget"
        | "purge"
        | "purge-discard-unapplied" => {
            let id = crate::id(&r.id)?;
            let mut e = journal_entry(a.store.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?)?;
            if r.op == "show-json" {
                let mut row = journal_metadata(&r.id, &e)?;
                add_backlinks(&mut row, &r.choice, |requested| {
                    journal_backlinks(p, config.as_ref().ok_or("E_PROFILE")?, a, id, requested)
                })?;
                if r.choice.split(',').any(|f| f == "text") {
                    e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                    row["text"] = e.entry.markdown().into();
                }
                a.last = Instant::now();
                return Ok(Reply::success(row.to_string()));
            }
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
                let body = e.entry.markdown();
                let mut reply = Reply::success(if r.op == "view" {
                    journal_view(p, config.as_ref().ok_or("E_PROFILE")?, a, body)?
                } else {
                    body
                });
                reply.revision = Some(e.revision);
                return Ok(reply);
            }
            if r.revision != Some(e.revision) {
                return Err("E_STALE_REVISION");
            }
            if r.op == "forget" {
                // CONF-08: a new epoch without the old history. With an account
                // the next sync makes it after its pull, and the record stays
                // as it is until the server has stored it, so no edit of
                // another device is lost (sync-v1 §5.7); without one, at once.
                let synced = match config.as_ref() {
                    Some(c) => crate::account::load(p, c, &a.keys)?.is_some(),
                    None => false,
                };
                a.last = Instant::now();
                if synced && a.store.is_local() {
                    return Err("E_RELOCK");
                }
                if synced {
                    match a.store.request_forget(id, e.revision) {
                        // The record holds a received item that is not
                        // applied yet; its epoch could not be made.
                        Err(privatale_core::native_store::Error::Unseen) => {
                            return Err("E_FORGET_UNSEEN");
                        }
                        other => other.safe("E_STORE")?,
                    }
                    return Ok(Reply::success("forget-pending".into()));
                }
                let (amk, v) = a.ring.current(a.keys.amk());
                match a.store.forget_history(id, e.revision, amk, v) {
                    // No account to ask, but this store has synced and the
                    // record holds an item it has not seen.
                    Err(privatale_core::native_store::Error::Unseen) => {
                        return Err("E_FORGET_UNSEEN");
                    }
                    other => other.map_err(|error| profile::store_error(error, "E_STORE"))?,
                };
                return Ok(Reply::success("forgotten".into()));
            }
            if r.op == "purge" || r.op == "purge-discard-unapplied" {
                // CONF-06: explicit empty-trash; only an already deleted record.
                if !e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_NOT_DELETED");
                }
                // CONF-12: its files are deleted once the purge marker is stored.
                crate::media::Media::open(&p.root())?
                    .note_purge(id, &e.entry.attachment_blobs().safe("E_DOCUMENT")?)?;
                let (amk, v) = a.ring.current(a.keys.amk());
                match a.store.purge_confirmed(
                    id,
                    e.revision,
                    amk,
                    v,
                    now_ms()? / 1000,
                    r.op == "purge-discard-unapplied",
                ) {
                    // Н17: the record holds an item this device has not seen
                    // (left out of a key rotation, or not yet applied).
                    Err(privatale_core::native_store::Error::Unseen) => {
                        return Err("E_PURGE_UNSEEN");
                    }
                    other => other.map_err(|error| profile::store_error(error, "E_STORE"))?,
                }
                if a.store.is_local() {
                    crate::media::Media::open(&p.root())?.discard_retired_local(id)?;
                }
                a.last = Instant::now();
                return Ok(Reply::success("purged".into()));
            }
            if r.op == "move" {
                if e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_DELETED");
                }
                let parent = r
                    .parent
                    .as_deref()
                    .map(|p| checked_parent(&a.store, Some(id), p))
                    .transpose()?;
                if e.entry.journal_parent().safe("E_DOCUMENT")? == parent {
                    return Ok(Reply::success("unchanged".into()));
                }
                e.entry
                    .edit_at(now_ms()?, |e| e.set_journal_parent(parent))
                    .safe("E_DOCUMENT")?;
            } else if r.op == "edit-date" {
                if e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_DELETED");
                }
                privatale_core::documents::dates::interval(&r.date).safe("E_DATE")?;
                if e.entry.entry_date().safe("E_DOCUMENT")? == r.date {
                    return Ok(Reply::success("unchanged".into()));
                }
                e.entry
                    .edit_at(now_ms()?, |e| e.set_entry_date(&r.date))
                    .safe("E_DOCUMENT")?;
            } else if r.op == "edit" || r.op == "edit-replace" {
                if e.entry.is_deleted().safe("E_DOCUMENT")? {
                    return Err("E_DELETED");
                }
                // Explicit external-editor plaintext export respects encrypted-only.
                e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
                if r.op == "edit-replace" {
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Replacement {
                        find: String,
                        replace: String,
                    }
                    let patch: Replacement = serde_json::from_str(&r.body).safe("E_USAGE")?;
                    e.entry
                        .edit_at(now_ms()?, |entry| {
                            privatale_core::documents::ai_access::replace_unique(
                                entry,
                                &patch.find,
                                &patch.replace,
                            )
                        })
                        .map_err(|error| match error {
                            privatale_core::documents::Error::InvalidPosition => "E_FIND_MATCH",
                            _ => "E_DOCUMENT",
                        })?;
                } else if r.body == e.entry.markdown() {
                    return Ok(Reply::success("unchanged".into()));
                } else {
                    e.entry
                        .edit_at(now_ms()?, |e| e.update_markdown(&r.body))
                        .safe("E_DOCUMENT")?;
                }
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
        "modules-release" => release::group(
            p,
            config.as_ref().ok_or("E_PROFILE")?,
            a,
            &r.choice,
            &r.body,
        )?,
        "account-takeover" => {
            crate::account::takeover(p, config.as_ref().ok_or("E_PROFILE")?, &a.keys, &r.token)?;
            Reply::success("confirmed".into())
        }
        "account-confirm" => {
            let c = config.as_ref().ok_or("E_PROFILE")?;
            crate::account::confirm(p, c, &a.keys, &r.code)?;
            refresh_format(p, c, a)?;
            Reply::success("confirmed".into())
        }
        "sync"
        | "test-record-enable"
        | "test-record-check-release"
        | "test-record-release"
        | "test-record-begin-release"
        | "devices"
        | "revoke"
        | "rotate" => {
            let c = config.as_ref().ok_or("E_PROFILE")?;
            if r.op == "test-record-enable" {
                rebuild::enable(label, p, c, a)?;
                a.last = Instant::now();
                return Ok(Reply::success("enabled".into()));
            }
            let mut account = crate::account::load(p, c, &a.keys)?
                .ok_or(a.format_block.unwrap_or("E_NO_ACCOUNT"))?;
            if a.store.is_local() {
                // Unlocked without the account, which has appeared since: this
                // handle queues nothing. Lock and unlock to pick it up.
                return Err("E_RELOCK");
            }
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
            let scheduled =
                r.op == "sync" && matches!(r.choice.as_str(), "scheduled" | "scheduled-contacts");
            let now = now_ms()? / 1000;
            if scheduled
                && a.format_block.is_none()
                && !a.store.retry_due("account", now).safe("E_STORE")?
            {
                return Ok(Reply::success("waiting".into()));
            }
            if r.op != "devices"
                && let Err(reason) = refresh_format_on(p, c, a, &mut client)
            {
                if r.op == "sync"
                    && matches!(reason, "E_SYNC_OFFLINE" | "E_SYNC_UNAVAILABLE")
                    && a.format_block.is_none()
                {
                    a.store
                        .record_retry("account", now, Some(reason))
                        .safe("E_STORE")?;
                }
                return Err(reason);
            }
            if r.op == "test-record-release" {
                match finish_module(label, p, c, &a.keys, &mut a.store)? {
                    release::Outcome::Released => return Ok(Reply::success("released".into())),
                    release::Outcome::Cancelled => return Err("E_RELEASE_PENDING"),
                    release::Outcome::Unmarked => {}
                }
            }
            let registration =
                crate::account::ensure_device_key(p, c, &a.keys, &mut account, &mut client);
            if r.op == "sync" {
                a.store
                    .record_retry("account", now, registration.err())
                    .safe("E_STORE")?;
            }
            registration?;
            a.ring.device_secret = account.device_secret.map(zeroize::Zeroizing::new);
            a.ring.recovery_recipient = account
                .recovery_public
                .map(|pk| (account.recovery_envelope, pk));
            match r.op.as_str() {
                "test-record-check-release"
                | "test-record-begin-release"
                | "test-record-release" => {
                    let mut module = module_store(p, c, a, label, false)?;
                    client.select_stream(Some(module.stream_id()));
                    let media = crate::media::Media::open(&p.root().join("modules").join(label))?;
                    if r.op != "test-record-check-release" {
                        crate::sync_engine::begin_release(
                            &mut module,
                            &media,
                            &mut client,
                            &c.module_dbkey(&a.keys, label),
                        )?;
                        drop(module);
                        if r.op == "test-record-release" {
                            if finish_module(label, p, c, &a.keys, &mut a.store)?
                                != release::Outcome::Released
                            {
                                return Err("E_RELEASE_PENDING");
                            }
                            Reply::success("released".into())
                        } else {
                            Reply::success("releasing".into())
                        }
                    } else {
                        crate::sync_engine::check_release(&mut module, &media, &mut client)?;
                        Reply::success("ready".into())
                    }
                }
                "sync" => {
                    let media = crate::media::Media::open(&p.root())?;
                    // Main always uses its backwards-compatible v1 alias.
                    let contacts_only = match r.choice.as_str() {
                        "" | "scheduled" => false,
                        "contacts" | "scheduled-contacts" => true,
                        _ => return Err("E_PROTOCOL"),
                    };
                    let selected = !contacts_only && a.store.sync_selected().safe("E_STORE")?;
                    let attempt_main =
                        !scheduled || a.store.retry_due("main", now).safe("E_STORE")?;
                    let mut engine = crate::sync_engine::Engine {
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
                        media: Some(&media),
                    };
                    let summary = if !attempt_main {
                        Ok(Default::default())
                    } else if selected {
                        engine.round()
                    } else {
                        engine.keys_only()
                    };
                    if attempt_main && selected && summary.is_ok() {
                        tags::migrate(p, c, a, None)?;
                        a.last_trash_check = Some(Instant::now());
                    }
                    let mut modules = std::collections::BTreeMap::new();
                    let mut module_error = None;
                    if !matches!(
                        &summary,
                        Err(crate::sync_engine::Failure::RestoreRequired
                            | crate::sync_engine::Failure::Sync(
                                crate::sync_v1::client::SyncError::Unauthenticated
                                    | crate::sync_v1::client::SyncError::DeviceRevoked
                                    | crate::sync_v1::client::SyncError::DeviceMismatch
                            ))
                    ) {
                        for label in privatale_core::stream_v1::modules() {
                            if contacts_only && label != privatale_core::stream_v1::CONTACTS {
                                continue;
                            }
                            if scheduled && !a.store.retry_due(label, now).safe("E_STORE")? {
                                continue;
                            }
                            let result = sync_module(label, p, c, a, &mut client, now);
                            if let Some(reason) = a.format_block {
                                return Err(reason);
                            }
                            if !matches!(result, Ok(None)) {
                                a.store
                                    .record_retry(label, now, result.as_ref().err().copied())
                                    .safe("E_STORE")?;
                            }
                            match result {
                                Ok(Some(summary)) => {
                                    modules.insert(label, summary);
                                }
                                Ok(None) => {}
                                Err(code) => {
                                    module_error.get_or_insert(code);
                                }
                            }
                        }
                    }
                    // Keep versions fetched by this round even when it failed later.
                    if a.ring.changed {
                        account.keys = a.ring.export();
                        crate::account::save(p, c, &a.keys, &account)?;
                        a.ring.changed = false;
                        // §6.2: only now, with the versions saved, may the
                        // server retire this device's envelopes up to them.
                        // Best effort: without it nothing is retired.
                        let _ = client.declare_held(a.ring.max());
                    }
                    let summary = summary.map_err(|e| match e {
                        crate::sync_engine::Failure::Sync(e) => crate::account::sync_error(e),
                        crate::sync_engine::Failure::Crypto => "E_CRYPTO",
                        crate::sync_engine::Failure::Store => "E_STORE",
                        crate::sync_engine::Failure::MigrationBackup => "E_MIGRATION_BACKUP",
                        crate::sync_engine::Failure::WaitingLimit => "E_WAITING_LIMIT",
                        crate::sync_engine::Failure::MissingKey => "E_KEY_MISSING",
                        crate::sync_engine::Failure::RecoveryRecipientMissing => "E_RECOVERY_KEY",
                        crate::sync_engine::Failure::RestoreRequired => "E_RESTORE_REQUIRED",
                        crate::sync_engine::Failure::Media => "E_MEDIA",
                    });
                    if attempt_main {
                        let failure = summary.as_ref().err().copied();
                        let gate = if matches!(
                            failure,
                            Some("E_SYNC_AUTH" | "E_SYNC_DEVICE" | "E_RESTORE_REQUIRED")
                        ) {
                            "account"
                        } else {
                            "main"
                        };
                        // Preserve the specific restore refusal if the store fence
                        // itself refuses to persist scheduling metadata.
                        if a.store.record_retry(gate, now, failure).is_err() {
                            return Err(failure.unwrap_or("E_STORE"));
                        }
                    }
                    if let Some(code) = module_error {
                        return Err(code);
                    }
                    if !modules.is_empty() {
                        Reply::success(
                            serde_json::json!({"main":summary?,"modules":modules}).to_string(),
                        )
                    } else {
                        Reply::success(serde_json::to_string(&summary?).safe("E_PROTOCOL")?)
                    }
                }
                "devices" => {
                    // SYNC-12: stale devices are shown, never removed automatically.
                    let me = crate::sync_v1::wire::uuid_string(&c.device);
                    let rows: Vec<_> = client
                        .devices()
                        .map_err(crate::account::sync_error)?
                        .into_iter()
                        .map(|d| {
                            let mut row = serde_json::json!({
                                "id": d.device_id,
                                "status": d.status,
                                "lastSeenAt": d.last_seen_at,
                                "stale": d.stale,
                                "key": d.public_key.is_some(),
                                "this": d.device_id == me,
                            });
                            use privatale_sync::keyring::{RevocationState, revocation_state};
                            if let Some(state) =
                                revocation_state(&a.ring, a.keys.amk(), c.owner, &d)
                            {
                                row["rotation"] = serde_json::json!(match state {
                                    RevocationState::Pending => "pending",
                                    RevocationState::Completed => "completed",
                                    RevocationState::Unverified => "unverified",
                                });
                            }
                            row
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

fn journal_metadata(
    id: &str,
    stored: &privatale_core::native_store::StoredEntry,
) -> Result<serde_json::Value> {
    let entry = &stored.entry;
    let mut row = serde_json::json!({
        "id": id, "revision": stored.revision, "date": entry.entry_date().safe("E_DOCUMENT")?,
        "deleted": entry.is_deleted().safe("E_DOCUMENT")?, "needsReview": entry.review().safe("E_DOCUMENT")?.is_some()
    });
    crate::calendar::add_copy_origin(&mut row, entry)?;
    Ok(row)
}

fn journal_entry(
    saved: privatale_core::native_store::StoredEntry,
) -> Result<privatale_core::native_store::StoredEntry> {
    if saved.entry.kind().safe("E_DOCUMENT")? != "entry" {
        return Err("E_NOT_FOUND");
    }
    Ok(saved)
}

fn recoverable_entry(
    store: &SyncStore,
    id: [u8; 16],
) -> Result<privatale_core::native_store::StoredEntry> {
    if let Some(entry) = store.load(id).safe("E_STORE")? {
        return journal_entry(entry);
    }
    Err(if store.is_retired(id).safe("E_STORE")? {
        "E_PURGED"
    } else {
        "E_NOT_FOUND"
    })
}

fn restore_revision(saved: &privatale_core::native_store::StoredEntry) -> Reply {
    let mut reply = Reply::success(String::new());
    reply.revision = Some(saved.revision);
    reply
}

pub(crate) fn trash_review_error(store: &SyncStore, entry: &Entry) -> Result<Option<&'static str>> {
    if store.sync_review(entry.id()).safe("E_STORE")?.is_some() {
        return Ok(Some("E_TRASH_REVIEW_REQUIRED"));
    }
    Ok(entry
        .review()
        .safe("E_DOCUMENT")?
        .is_some()
        .then_some("E_TRASH_ENTRY_REVIEW_REQUIRED"))
}

fn restore_entry(
    store: &mut SyncStore,
    saved: &mut privatale_core::native_store::StoredEntry,
    expected: Option<u64>,
    (amk, version): (&[u8; 32], u32),
) -> Result<()> {
    if expected != Some(saved.revision) {
        return Err("E_STALE_REVISION");
    }
    if let Some(code) = trash_review_error(store, &saved.entry)? {
        return Err(code);
    }
    if !saved.entry.is_deleted().safe("E_DOCUMENT")? {
        return Ok(());
    }
    saved
        .entry
        .edit_at(now_ms()?, |entry| entry.restore())
        .safe("E_DOCUMENT")?;
    match store.local_commit(&saved.entry, expected, amk, version) {
        Err(privatale_core::native_store::Error::StaleRevision) => Err("E_STALE_REVISION"),
        other => other.map(|_| ()).safe("E_STORE"),
    }
}

/// Typed core errors of attachment operations, as fixed codes.
fn attachment_error(e: privatale_core::documents::Error) -> &'static str {
    use privatale_core::documents::Error as D;
    match e {
        D::InvalidAttachment => "E_ATTACHMENT",
        D::NotFound | D::DocumentPurged => "E_NOT_FOUND",
        D::ReviewRequired => "E_REVIEW_REQUIRED",
        D::StaleReview => "E_REVIEW",
        D::TooLarge => "E_LIMIT",
        _ => "E_DOCUMENT",
    }
}

/// The passed file must be a regular file opened as required. The plaintext
/// output must also be an empty unlinked `O_TMPFILE`, so that a failed
/// export never leaves part of a file behind (the CLI links it on success).
fn passed_file(fd: Option<OwnedFd>, write: bool) -> Result<fs::File> {
    let fd = fd.ok_or("E_PROTOCOL")?;
    let file = fs::File::from(fd);
    let m = file.metadata().safe("E_FILE")?;
    // SAFETY: F_GETFL on a descriptor this function owns.
    let flags = unsafe { libc::fcntl(file.as_fd().as_raw_fd(), libc::F_GETFL) };
    let mode = flags & libc::O_ACCMODE;
    let ok = if write {
        m.nlink() == 0 && m.len() == 0 && (mode == libc::O_WRONLY || mode == libc::O_RDWR)
    } else {
        mode == libc::O_RDONLY || mode == libc::O_RDWR
    };
    if flags < 0 || !m.is_file() || !ok {
        return Err("E_FILE");
    }
    Ok(file)
}

type MediaClient = crate::sync_v1::client::Client<crate::sync_v1::http::HttpExchange>;
fn media_client(
    p: &Paths,
    c: &Config,
    keys: &secure::Keys,
    store: &SyncStore,
    module: bool,
) -> Result<MediaClient> {
    if !store.sync_selected().safe("E_STORE")? {
        return Err("E_MEDIA_MISSING");
    }
    let account = crate::account::load(p, c, keys)?.ok_or("E_NO_ACCOUNT")?;
    let mut client = crate::account::client(
        &account.server,
        &account.ca_pem,
        &account.token,
        c.device,
        c.owner,
    )?;
    if module {
        client.select_stream(Some(store.stream_id()));
    }
    Ok(client)
}
fn fetch_error(f: crate::media::Fetch) -> &'static str {
    match f {
        crate::media::Fetch::Crypto => "E_CRYPTO",
        crate::media::Fetch::Missing => "E_MEDIA_MISSING",
        crate::media::Fetch::Sync(e) => crate::account::sync_error(e),
        crate::media::Fetch::Io(code) => code,
    }
}
/// CONF-12 attachment operations on record `r.id` (sync-v1 §7.1).
fn attachment(
    p: &Paths,
    c: &Config,
    a: &mut Active,
    r: &Request,
    fd: Option<OwnedFd>,
) -> Result<Reply> {
    let id = crate::id(&r.id)?;
    let mut dir = p.root();
    let mut module = match r.module.as_str() {
        "" => None,
        privatale_core::stream_v1::FINANCE => {
            let mut store = module_store(p, c, a, &r.module, false)?;
            a.ring.install(&mut store, a.keys.amk())?;
            dir = dir.join("modules").join(&r.module);
            Some(store)
        }
        _ => return Err("E_PROTOCOL"),
    };
    let store = module.as_mut().unwrap_or(&mut a.store);
    let media = crate::media::Media::open(&dir)?;
    let mut e = store.load(id).safe("E_STORE")?.ok_or("E_NOT_FOUND")?;
    if r.module.is_empty() {
        e = journal_entry(e)?;
    }
    if r.op == "attachment-revision" {
        let mut reply = Reply::success(String::new());
        reply.revision = Some(e.revision);
        return Ok(reply);
    }
    if r.op == "attachment-list" {
        // Captions are record text: same plaintext policy as `show`.
        e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
        let mut rows = Vec::new();
        for (aid, m) in e.entry.attachments().map_err(attachment_error)? {
            let mut row = serde_json::json!({
                "id": crate::hex(&aid),
                "mime": m.mime,
                "size": m.size,
                "createdAt": m.created_at,
                "caption": m.caption,
                "deleted": m.deleted,
                "review": e.entry.attachment_review(aid).map_err(attachment_error)?.is_some(),
                "local": media.has(id, m.blob_id),
            });
            if let Some(name) = m.file_name {
                row["fileName"] = name.into();
            }
            rows.push(row);
        }
        let mut reply = Reply::success(serde_json::to_string(&rows).safe("E_PROTOCOL")?);
        reply.revision = Some(e.revision);
        return Ok(reply);
    }
    if r.op == "attachment-get" {
        let mut out = passed_file(fd, true)?;
        e.entry.plaintext_export().safe("E_ENCRYPTED_ONLY")?;
        let aid = crate::id(&r.attachment)?;
        let m = e
            .entry
            .attachment(aid)
            .map_err(attachment_error)?
            .ok_or("E_NOT_FOUND")?;
        if m.deleted {
            return Err("E_DELETED");
        }
        // Download only what is not stored here; that needs the account.
        let mut client = if media.has(id, m.blob_id) {
            None
        } else {
            Some(media_client(p, c, &a.keys, store, !r.module.is_empty())?)
        };
        media
            .export(c.owner, id, &m, client.as_mut(), &mut out)
            .map_err(fetch_error)?;
        out.sync_all().safe("E_OUTPUT")?;
        return Ok(Reply::success("saved".into()));
    }
    // Every change is bound to the revision the CLI read just before.
    if r.revision != Some(e.revision) {
        return Err("E_STALE_REVISION");
    }
    if e.entry.is_deleted().safe("E_DOCUMENT")? {
        return Err("E_DELETED");
    }
    let stamp = now_ms()?;
    let (amk, v) = a.ring.current(a.keys.amk());
    let mut reply = "saved".to_string();
    match r.op.as_str() {
        "attachment-add" => {
            let mut input = passed_file(fd, false)?;
            let size = input.metadata().safe("E_FILE")?.len();
            let mime = if r.mime.is_empty() {
                "application/octet-stream"
            } else {
                r.mime.as_str()
            };
            let sealed = media.seal(c.owner, id, &mut input, size)?;
            let spec = AttachmentSpec {
                id: crate::random::<16>()?,
                blob_id: sealed.blob_id,
                mime: mime.into(),
                size,
                created_at: stamp / 1000,
                caption: String::new(),
                file_key: sealed.file_key,
            };
            let added = e
                .entry
                .edit_at(stamp, |entry| {
                    entry.add_named_attachment(&spec, Some(&r.body))
                })
                .map_err(attachment_error)
                .and_then(|_| {
                    store
                        .local_commit(&e.entry, Some(e.revision), amk, v)
                        .safe("E_STORE")
                });
            if let Err(code) = added {
                media.discard(id, sealed.blob_id);
                return Err(code);
            }
            reply = crate::hex(&spec.id);
        }
        op => {
            let aid = crate::id(&r.attachment)?;
            e.entry
                .edit_at(stamp, |entry| match op {
                    "attachment-caption" => entry.set_attachment_caption(aid, &r.body),
                    "attachment-remove" => entry.remove_attachment(aid, stamp / 1000),
                    "attachment-restore" => entry.restore_attachment(aid),
                    "attachment-review" => {
                        let choice = match r.choice.as_str() {
                            "keep-deleted" => ReviewChoice::KeepDeleted,
                            "restore" => ReviewChoice::Restore,
                            _ => return Err(privatale_core::documents::Error::InvalidSchema),
                        };
                        let review = entry
                            .attachment_review(aid)?
                            .ok_or(privatale_core::documents::Error::StaleReview)?;
                        entry.resolve_review(&review.token, choice)
                    }
                    _ => Err(privatale_core::documents::Error::InvalidSchema),
                })
                .map_err(|e| match e {
                    privatale_core::documents::Error::InvalidSchema => "E_COMMAND",
                    e => attachment_error(e),
                })?;
            store
                .local_commit(&e.entry, Some(e.revision), amk, v)
                .safe("E_STORE")?;
        }
    }
    Ok(Reply::success(reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_backlinks_preserve_default_show_and_fail_explicit_requests() {
        let base = serde_json::json!({"id":"record","revision":1});
        let mut row = base.clone();
        add_backlinks(&mut row, "", |explicit| {
            assert!(!explicit);
            Err("E_RESTORE_REQUIRED")
        })
        .unwrap();
        assert_eq!(row, base);
        assert_eq!(
            add_backlinks(&mut row, "id,backlinks", |explicit| {
                assert!(explicit);
                Err("E_STORE")
            }),
            Err("E_STORE")
        );
        add_backlinks(&mut row, "revision", |_| panic!("unrequested lookup")).unwrap();
        let link = serde_json::json!({"id":"source"});
        add_backlinks(&mut row, "", |_| Ok(vec![link.clone()])).unwrap();
        assert_eq!(row["backlinks"][0], link);
    }

    #[test]
    fn locked_deep_doctor_finishes_before_opening_any_path() {
        let missing = std::env::temp_dir().join(crate::hex(&crate::uuid().unwrap()));
        let paths = Paths {
            data: missing.clone(),
            vault: missing.clone(),
            runtime: missing.clone(),
            profile: "test".into(),
        };
        let result = doctor(&paths, None, None, &Request::new("doctor-deep")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&result.body).unwrap(),
            serde_json::json!({"status":"unchecked"})
        );
        assert!(!missing.exists());
    }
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
    fn journal_copy_json_preserves_the_original_metadata_fields() {
        use privatale_core::documents::{CopyIdentity, PurgeRecovery, Replica};
        use privatale_core::native_store::StoredEntry;
        let replica = Replica {
            device_id: [1; 16],
            peer_id: 1,
        };
        let id = [2; 16];
        let entry = Entry::create(id, 1, replica, BUDGET, 10, "2026-11-12", "old").unwrap();
        let mut stored = StoredEntry { entry, revision: 7 };
        let mut expected = serde_json::json!({"id":crate::hex(&id), "revision":7, "date":"2026-11-12", "deleted":false, "needsReview":false});
        assert_eq!(
            journal_metadata(&crate::hex(&id), &stored).unwrap(),
            expected
        );
        let base = stored.entry.recovery_base();
        stored.entry.splice(0, 0, "offline").unwrap();
        let identity = CopyIdentity {
            id: [3; 16],
            created_at: 11,
            source_revision: stored.revision,
        };
        let PurgeRecovery::ConflictCopy { copy, .. } = stored
            .entry
            .recover_purged(id, Some(&base), identity)
            .unwrap()
        else {
            panic!("expected a conflict copy")
        };
        let copied = StoredEntry {
            entry: *copy,
            revision: 1,
        };
        expected["id"] = crate::hex(&identity.id).into();
        expected["revision"] = 1.into();
        expected["copyOf"] = format!("journal/{}", crate::hex(&id)).into();
        expected["copyOfRevision"] = 7.into();
        assert_eq!(
            journal_metadata(&crate::hex(&identity.id), &copied).unwrap(),
            expected
        );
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
        let reply = dispatch(&f.paths, &mut cfg, &mut active, &init, None).unwrap();
        assert!(crate::account::parse_code(&reply.body).is_ok());
        assert!(active.is_none());
        let mut unlock = Request::new("unlock");
        unlock.password = init.password.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &unlock, None).unwrap();
        let mut confirm = Request::new("profile-confirm");
        confirm.code = reply.body.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &confirm, None).unwrap();
        let a = active.as_mut().unwrap();
        let frame = std::fs::read(f.paths.root().join("recovery.pte")).unwrap();
        let config = Config::read(&f.paths).unwrap();
        let raw_config = std::fs::read(f.paths.config()).unwrap();
        for secret in [a.keys.amk(), a.keys.marker()] {
            for bytes in [&frame, &raw_config, &config.envelope] {
                assert!(!bytes.windows(secret.len()).any(|part| part == secret));
                assert!(
                    !bytes
                        .windows(64)
                        .any(|part| part == crate::hex(secret).as_bytes())
                );
            }
        }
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
            dispatch(&f.paths, &mut cfg, &mut active, &begin, None),
            Err("E_ENCRYPTED_ONLY")
        ));
        begin.op = "show".into();
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin, None),
            Err("E_ENCRYPTED_ONLY")
        ));
        begin.op = "view".into();
        assert!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin, None)
                .unwrap()
                .ok
        );
        begin.op = "revision".into();
        let current = dispatch(&f.paths, &mut cfg, &mut active, &begin, None).unwrap();
        assert!(current.body.is_empty());
        let mut rm = Request::new("rm");
        rm.id = begin.id.clone();
        rm.revision = current.revision;
        dispatch(&f.paths, &mut cfg, &mut active, &rm, None).unwrap();
        let mut trash = Request::new("trash-list");
        trash.body = "{}".into();
        let listed = dispatch(&f.paths, &mut cfg, &mut active, &trash, None).unwrap();
        assert!(!listed.body.contains("synthetic private view"));
        let page: serde_json::Value = serde_json::from_str(&listed.body).unwrap();
        assert_eq!(page["items"][0]["id"], begin.id);
        assert_eq!(page["items"][0]["deleted"], true);
        assert!(page["items"][0].get("text").is_none());
        let mut wrong = Request::new("status");
        wrong.version = 2;
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &wrong, None),
            Err("E_PROTOCOL")
        ));
        let old_peer = active.as_ref().unwrap().store.replica().peer_id;
        dispatch(&f.paths, &mut cfg, &mut active, &Request::new("lock"), None).unwrap();
        assert!(active.is_none());
        assert!(matches!(
            dispatch(&f.paths, &mut cfg, &mut active, &begin, None),
            Err("E_LOCKED")
        ));
        let mut restore = Request::new("restore");
        restore.password = init.password.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &restore, None).unwrap();
        dispatch(&f.paths, &mut cfg, &mut active, &unlock, None).unwrap();
        assert_ne!(old_peer, active.as_ref().unwrap().store.replica().peer_id);
        sync_reviews_go_through_dispatch(&f.paths, &mut cfg, &mut active);
        active = None;
        assert!(active.is_none());
    }
    fn sync_reviews_go_through_dispatch(
        p: &Paths,
        config: &mut Option<Config>,
        active: &mut Option<Active>,
    ) {
        use privatale_core::{
            native_store::{ApplyResult, Delivery, EncryptedItem, MailboxTransport},
            sync_item_v1::{self, Kind},
        };
        for (sequence, choice) in [
            (1, "accept-remote"),
            (2, "keep-copy"),
            (3, "keep-copy-without-unreadable"),
        ] {
            let c = config.as_ref().unwrap();
            let a = active.as_mut().unwrap();
            if a.store.is_local() {
                // Treat the reopened test profile as a sync participant; the
                // test delivers authenticated synthetic items without a network.
                a.store = SyncStore::new(
                    Store::open(
                        &p.store(),
                        &c.dbkey(&a.keys),
                        c.owner,
                        c.device,
                        *a.keys.marker(),
                        BUDGET,
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            let id = crate::uuid().unwrap();
            let mut local =
                Entry::create(id, 1, a.store.replica(), BUDGET, 1, "2026-11-12", "local").unwrap();
            let mut omitted = Vec::new();
            if choice == "keep-copy-without-unreadable" {
                let root = p.root();
                let media = crate::media::Media::open(&root).unwrap();
                let blob = media.seal(c.owner, id, &mut &b"data"[..], 4).unwrap();
                let aid = crate::uuid().unwrap();
                local
                    .add_attachment(&AttachmentSpec {
                        id: aid,
                        blob_id: blob.blob_id,
                        mime: "application/octet-stream".into(),
                        size: 4,
                        created_at: 1,
                        caption: String::new(),
                        file_key: blob.file_key,
                    })
                    .unwrap();
                // A present file with invalid framing (wrong length).
                std::fs::write(
                    root.join("media")
                        .join(crate::hex(&id))
                        .join(crate::hex(&blob.blob_id)),
                    [],
                )
                .unwrap();
                omitted.push(serde_json::json!({"id": crate::hex(&aid), "reason": "corrupt"}));
            }
            let (amk, v) = a.ring.current(a.keys.amk());
            a.store.local_commit(&local, None, amk, v).unwrap();
            local.update_markdown("remote").unwrap();
            let packet = local.forget_history().unwrap();
            let context = sync_item_v1::Context {
                owner_id: c.owner,
                doc_id: id,
                item_id: crate::uuid().unwrap(),
                device_id: crate::uuid().unwrap(),
                key_version: v,
                kind: Kind::Epoch,
                epoch: packet.epoch,
                covers_up_to_seq: None,
            };
            let ciphertext = sync_item_v1::seal(amk, &context, &packet.bytes).unwrap();
            MailboxTransport::open(&p.store(), c.owner)
                .unwrap()
                .receive(&Delivery {
                    seq: sequence,
                    item: EncryptedItem {
                        context,
                        ciphertext,
                    },
                })
                .unwrap();
            assert_eq!(
                a.store.apply_next_at(amk, v, 2).unwrap(),
                ApplyResult::NeedsReview(sequence)
            );
            let response =
                dispatch(p, config, active, &Request::new("sync-reviews"), None).unwrap();
            let reviews: Vec<serde_json::Value> = serde_json::from_str(&response.body).unwrap();
            assert_eq!(reviews.len(), 1);
            let mut restore = Request::new("trash-restore");
            restore.id = crate::hex(&id);
            restore.revision = reviews[0]["revision"].as_u64();
            assert!(matches!(
                dispatch(p, config, active, &restore, None),
                Err("E_TRASH_REVIEW_REQUIRED")
            ));
            let mut r = Request::new("resolve-sync-review");
            r.id = crate::hex(&id);
            assert_eq!(reviews[0]["source"], r.id);
            r.sequence = reviews[0]["sequence"].as_u64();
            r.choice = choice.into();
            assert!(matches!(
                dispatch(p, config, active, &r, None),
                Err("E_STALE_REVISION")
            ));
            r.revision = reviews[0]["revision"].as_u64();
            let response = dispatch(p, config, active, &r, None).unwrap();
            let result: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            let a = active.as_ref().unwrap();
            assert_eq!(
                a.store.load(id).unwrap().unwrap().entry.markdown(),
                "remote"
            );
            assert_eq!(result["missingAttachments"], 0);
            assert_eq!(result["omittedAttachments"], serde_json::json!(omitted));
            if choice != "accept-remote" {
                let copy = crate::id(result["copy"].as_str().unwrap()).unwrap();
                assert_eq!(
                    a.store.load(copy).unwrap().unwrap().entry.markdown(),
                    "local"
                );
                let review_revision = r.revision.unwrap();
                let expected = serde_json::json!({
                    "id": crate::hex(&copy), "date":"2026-11-12", "deleted":false,
                    "revision":1, "needsReview":false, "copyOf":format!("journal/{}", crate::hex(&id)),
                    "copyOfRevision":review_revision
                });
                let mut show = Request::new("show-json");
                show.id = crate::hex(&copy);
                let shown = dispatch(p, config, active, &show, None).unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&shown.body).unwrap(),
                    expected
                );
                let mut list = Request::new("calendar");
                list.body = "{}".into();
                let page = dispatch(p, config, active, &list, None).unwrap();
                let page: serde_json::Value = serde_json::from_str(&page.body).unwrap();
                assert!(page["items"].as_array().unwrap().contains(&expected));
            } else {
                assert!(result["copy"].is_null());
            }
        }
    }
    /// CONF-12 through the real dispatch: a file passed as a descriptor, a
    /// removal concurrent with a caption change from another replica, the
    /// review shown in the list and resolved, and an export into an unlinked
    /// temporary file.
    #[test]
    fn attachments_go_through_dispatch_with_passed_files_conf12() {
        if std::env::var_os("P3_AGENT_PROBE").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "agent::tests::attachments_go_through_dispatch_with_passed_files_conf12",
                    "--test-threads=1",
                ])
                .env("P3_AGENT_PROBE", "isolated")
                .env("RUST_MIN_STACK", "262144")
                .env("MALLOC_ARENA_MAX", "1")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        use std::io::{Read, Seek, Write};
        use std::os::fd::FromRawFd;
        secure::harden().unwrap();
        allocation::install().unwrap();
        let f = Fixture::new();
        let _lease = f.paths.lease().unwrap();
        let (mut cfg, mut active) = (None, None);
        let mut init = Request::new("init");
        init.headless = true;
        init.password = "synthetic-local-test-passphrase".into();
        let reply = dispatch(&f.paths, &mut cfg, &mut active, &init, None).unwrap();
        let mut unlock = Request::new("unlock");
        unlock.password = init.password.clone();
        dispatch(&f.paths, &mut cfg, &mut active, &unlock, None).unwrap();
        macro_rules! run {
            ($r:expr) => {
                dispatch(&f.paths, &mut cfg, &mut active, $r, None)
            };
            ($r:expr, $fd:expr) => {
                dispatch(&f.paths, &mut cfg, &mut active, $r, Some($fd))
            };
        }
        let mut add = Request::new("add");
        add.body = "record".into();
        add.date = "2026-11-15".into();
        assert!(matches!(run!(&add), Err("E_PROFILE_CONFIRM_REQUIRED")));
        let mut confirm = Request::new("profile-confirm");
        confirm.code = reply.body.clone();
        run!(&confirm).unwrap();
        let record = run!(&add).unwrap().body.clone();
        macro_rules! revision {
            () => {{
                let mut r = Request::new("revision");
                r.id = record.clone();
                run!(&r).unwrap().revision
            }};
        }
        let memfd = |bytes: &[u8]| {
            // SAFETY: a valid C string; the descriptor is owned by the file.
            let fd = unsafe { libc::memfd_create(c"attachment".as_ptr(), libc::MFD_CLOEXEC) };
            let mut file = unsafe { fs::File::from_raw_fd(fd) };
            file.write_all(bytes).unwrap();
            file.rewind().unwrap();
            OwnedFd::from(file)
        };
        let bytes: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut attach = Request::new("attachment-add");
        attach.id = record.clone();
        attach.mime = "image/png".into();
        attach.body = "dir/sub\\photo\n.png".into();
        // Without a file, or with a stale revision, nothing is attached.
        assert!(matches!(
            run!(&attach),
            Err("E_STALE_REVISION") | Err("E_PROTOCOL")
        ));
        attach.revision = revision!();
        assert!(matches!(run!(&attach), Err("E_PROTOCOL")));
        let aid = run!(&attach, memfd(&bytes)).unwrap().body.clone();
        // A descriptor on any other operation is refused.
        assert!(matches!(
            run!(&Request::new("status"), memfd(b"x")),
            Err("E_PROTOCOL")
        ));
        // Another replica changes the caption while this one removes it.
        let a = active.as_mut().unwrap();
        let id = crate::id(&record).unwrap();
        let base = a.store.load(id).unwrap().unwrap();
        let other = privatale_core::documents::Replica {
            device_id: [0x77; 16],
            peer_id: 0x7777,
        };
        let mut b = Entry::from_snapshot(&base.entry.snapshot().unwrap(), other, BUDGET).unwrap();
        let version = b.version();
        let att = crate::id(&aid).unwrap();
        b.edit_at(now_ms().unwrap(), |e| {
            e.set_attachment_caption(att, "from B")
        })
        .unwrap();
        let mut remove = Request::new("attachment-remove");
        remove.id = record.clone();
        remove.attachment = aid.clone();
        remove.revision = revision!();
        run!(&remove).unwrap();
        let a = active.as_mut().unwrap();
        let mut merged = a.store.load(id).unwrap().unwrap();
        merged
            .entry
            .apply(&b.changes_since(&version).unwrap())
            .unwrap();
        a.store
            .local_commit(&merged.entry, Some(merged.revision), a.keys.amk(), 1)
            .unwrap();
        let mut list = Request::new("attachment-list");
        list.id = record.clone();
        let listed = run!(&list).unwrap().body.clone();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&listed).unwrap()[0]["fileName"],
            "photo.png"
        );
        assert!(
            listed.contains("\"review\":true") && listed.contains("\"deleted\":true"),
            "{listed}"
        );
        // A removed attachment cannot be exported; restoring needs the review.
        let tmp = |dir: &std::path::Path| {
            let path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: a valid C string; the descriptor is owned by the file.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                    0o600,
                )
            };
            assert!(fd >= 0);
            unsafe { fs::File::from_raw_fd(fd) }
        };
        let mut get = Request::new("attachment-get");
        get.id = record.clone();
        get.attachment = aid.clone();
        let out = tmp(&f.ram);
        assert!(matches!(
            run!(&get, OwnedFd::from(out.try_clone().unwrap())),
            Err("E_DELETED")
        ));
        let mut restore = Request::new("attachment-restore");
        restore.id = record.clone();
        restore.attachment = aid.clone();
        restore.revision = revision!();
        assert!(matches!(run!(&restore), Err("E_REVIEW_REQUIRED")));
        let mut review = Request::new("attachment-review");
        review.id = record.clone();
        review.attachment = aid.clone();
        review.choice = "restore".into();
        review.revision = revision!();
        run!(&review).unwrap();
        let listed = run!(&list).unwrap().body.clone();
        assert!(
            listed.contains("\"review\":false")
                && listed.contains("\"deleted\":false")
                && listed.contains("\"caption\":\"from B\"")
                && listed.contains("\"local\":true"),
            "{listed}"
        );
        // Plaintext only into an unlinked temporary file; then it is complete.
        let linked = f.ram.join("linked");
        let named = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&linked)
            .unwrap();
        assert!(matches!(run!(&get, OwnedFd::from(named)), Err("E_FILE")));
        let mut out = tmp(&f.ram);
        run!(&get, OwnedFd::from(out.try_clone().unwrap())).unwrap();
        out.rewind().unwrap();
        let mut back = Vec::new();
        out.read_to_end(&mut back).unwrap();
        assert!(back == bytes, "exported {} bytes", back.len());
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
