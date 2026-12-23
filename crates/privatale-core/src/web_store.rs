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
//! Single-writer encrypted browser journal. Storage implements atomic compare and swap.
//! Plaintext projections are rebuilt on every unlock and never cross the storage port.
use crate::{
    documents::{
        self, Budget, DocumentId as Id, Entry, Packet, Replica,
        dates::{self, JournalDateKey},
        query::Query,
        search,
        tags::Catalog,
        tree::Node,
    },
    operations::{Key, events::Events, store::*},
    ports::EntropySource,
    sync_item_v1::{self as wire, Context, Kind},
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::{Rc, Weak},
};
use zeroize::Zeroizing;
fn open_error(e: Error) -> crate::operations::Code {
    if e == Error::NewerLayout {
        "E_LAYOUT_OUTDATED".into()
    } else {
        "E_STORE".into()
    }
}
mod pages;
mod replication;
pub mod vault;

pub type Rows = BTreeMap<Id, Vec<u8>>;
pub type Updates = BTreeMap<Id, Option<Vec<u8>>>;
/// One profile per database. A missing store has generation zero.
/// Compare the generation and apply *all* changes or none, including the increment.
pub trait Storage {
    fn read(&self) -> Result<(u64, Rows), Error>;
    fn commit(&self, expected: u64, updates: Updates) -> Result<(), Error>;
}

#[derive(Default)]
pub struct MemoryStorage(RefCell<(u64, Rows)>);
impl Storage for MemoryStorage {
    fn read(&self) -> Result<(u64, Rows), Error> {
        Ok(self.0.borrow().clone())
    }
    fn commit(&self, expected: u64, changes: Updates) -> Result<(), Error> {
        let mut data = self.0.borrow_mut();
        if expected != data.0 {
            return Err(Error::StaleRevision);
        }
        let next = expected.checked_add(1).ok_or(Error::CounterExhausted)?;
        for (id, value) in changes {
            if let Some(row) = value {
                data.1.insert(id, row);
            } else {
                data.1.remove(&id);
            }
        }
        data.0 = next;
        Ok(())
    }
}
const META: Id = [0; 16];
const LAYOUT: u32 = 3;
const PAGE: usize = 512 * 1024;
const QUEUE_LIMIT: usize = 4096;
const WAITING_LIMIT: usize = 1024;
const QUEUE_BYTES: usize = 64 << 20;

fn fits<'a>(mut items: impl Iterator<Item = &'a EncryptedItem>, limit: usize) -> bool {
    items
        .try_fold((limit, QUEUE_BYTES), |(rows, bytes), item| {
            Some((
                rows.checked_sub(1)?,
                bytes.checked_sub(item.ciphertext.len())?,
            ))
        })
        .is_some()
}
/// Stored only in the authenticated local manifest. The body is already
/// encrypted by blob-v1 and may be replayed byte-for-byte after a crash.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upload {
    pub document: Id,
    pub attachment: Id,
    pub blob: Id,
    pub total: u64,
    pub digest: [u8; 32],
    pub chunks: Vec<[u8; 32]>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Progress {
    layout: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pages: pages::Directory,
    #[serde(default, skip_serializing_if = "is_zero")]
    minimum_format: u32,
    #[serde(default)]
    binding: Option<Id>,
    #[serde(default)]
    recovery_recipient: Option<(Id, [u8; 32])>,
    #[serde(default)]
    pending_revoke: Option<Id>,
    #[serde(default)]
    versions: Vec<EncryptedItem>,
    #[serde(default)]
    digests: Vec<(Id, [u8; 32])>,
    peer: u64,
    cursor: u64,
    own: u64,
    retired: BTreeSet<Id>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    uploads: Vec<Rc<Upload>>,
    #[serde(default, skip_serializing_if = "is_zero")]
    queue_offset: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    inbox_offset: u32,
    queue: Vec<Rc<Queued>>,
    inbox: BTreeMap<u64, Rc<Delivery>>,
    quarantine: Vec<Delivery>,
    pending: Vec<Delivery>,
    reviews: Vec<Delivery>,
    forget: BTreeSet<Id>,
    snapshots: Vec<EncryptedItem>,
    #[serde(default)]
    changes: Vec<(Id, u64, u64, u64)>,
    #[serde(default)]
    provisional: Vec<Delivery>,
}
fn is_zero(v: &u32) -> bool {
    *v == 0
}
impl Progress {
    fn waiting(&self, id: Id) -> bool {
        let installed = self.versions.len() + 1;
        self.quarantine
            .iter()
            .any(|d| d.item.context.doc_id == id && d.item.context.key_version as usize > installed)
            || self
                .pending
                .iter()
                .chain(&self.reviews)
                .chain(&self.provisional)
                .chain(self.inbox.values().map(Rc::as_ref))
                .any(|d| d.item.context.doc_id == id)
    }
    fn cancel(&mut self, id: Id) {
        self.queue.retain(|q| q.item.context.doc_id != id);
        self.snapshots.retain(|q| q.context.doc_id != id);
        self.forget.remove(&id);
        self.changes.retain(|t| t.0 != id);
    }
    fn retire(&mut self, id: Id) {
        self.cancel(id);
        self.retired.insert(id);
    }
    fn account_change(&mut self, id: Id, seq: u64, size: usize) {
        if let Some(t) = self.changes.iter_mut().find(|t| t.0 == id) {
            t.1 = t.1.saturating_add(1);
            t.2 = t.2.saturating_add(size as u64);
            t.3 = t.3.max(seq);
        } else {
            self.changes.push((id, 1, size as u64, seq))
        }
    }
}

struct Ledger {
    disk: Rc<dyn Storage>,
    generation: u64,
    owner: Id,
    stream: Id,
    device: Id,
    root: Zeroizing<[u8; 32]>,
    keys: BTreeMap<u32, Zeroizing<[u8; 32]>>,
    entropy: Box<dyn EntropySource>,
    progress: Progress,
}
fn crypto(e: wire::Error) -> Error {
    match e {
        wire::Error::EntropyUnavailable => Error::EntropyUnavailable,
        _ => Error::Crypto,
    }
}
fn invalid(_: documents::Error) -> Error {
    Error::InvalidDocument
}

impl Ledger {
    fn random(&mut self) -> Result<Id, Error> {
        let mut id = [0; 16];
        self.entropy.fill(&mut id).map_err(crypto)?;
        if id == META {
            return Err(Error::EntropyUnavailable);
        }
        Ok(id)
    }
    // A separate local key domain binds the profile, address, generation and page count.
    fn context(&self, id: Id, generation: u64, page: u32, count: u32) -> Context {
        let mut item = [0; 16];
        item[..8].copy_from_slice(&generation.to_be_bytes());
        item[8..12].copy_from_slice(&page.to_be_bytes());
        item[12..].copy_from_slice(&count.to_be_bytes());
        Context {
            owner_id: self.owner,
            device_id: self.device,
            doc_id: id,
            item_id: item,
            kind: Kind::Change,
            key_version: 1,
            epoch: 1,
            covers_up_to_seq: None,
        }
    }
    fn seal(&mut self, id: Id, data: &[u8]) -> Result<Vec<u8>, Error> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        let mut out = generation.to_be_bytes().to_vec();
        let count = u32::try_from(data.len().div_ceil(PAGE)).map_err(|_| Error::QueueFull)?;
        out.extend(count.to_be_bytes());
        for (i, page) in data.chunks(PAGE).enumerate() {
            let c = self.context(id, generation, i as u32, count);
            let bytes =
                wire::seal_with_entropy(&self.root, &c, page, &mut |buf| self.entropy.fill(buf))
                    .map_err(crypto)?;
            out.extend((bytes.len() as u32).to_be_bytes());
            out.extend(bytes);
        }
        Ok(out)
    }
    fn unseal(&self, id: Id, mut bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let generation = u64::from_be_bytes(
            bytes
                .split_off(..8)
                .ok_or(Error::Crypto)?
                .try_into()
                .unwrap(),
        );
        let count = u32::from_be_bytes(
            bytes
                .split_off(..4)
                .ok_or(Error::Crypto)?
                .try_into()
                .unwrap(),
        );
        if generation == 0
            || generation > self.generation
            || id == META && generation != self.generation
            || count == 0
        {
            return Err(Error::Crypto);
        }
        let mut data = Zeroizing::new(Vec::new());
        for i in 0..count {
            let len = u32::from_be_bytes(
                bytes
                    .split_off(..4)
                    .ok_or(Error::Crypto)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            let page = bytes.split_off(..len).ok_or(Error::Crypto)?;
            let body = Zeroizing::new(
                wire::open(&self.root, &self.context(id, generation, i, count), page)
                    .map_err(crypto)?,
            );
            data.extend_from_slice(&body);
        }
        if !bytes.is_empty() {
            return Err(Error::Crypto);
        }
        Ok(data)
    }
    fn commit(&mut self, mut next: Progress, mut updates: Updates) -> Result<(), Error> {
        // Refuse the transaction before publishing the snapshot or its event.
        if !fits(next.queue.iter().map(|q| &q.item), QUEUE_LIMIT)
            || !fits(next.inbox.values().map(|d| &d.item), QUEUE_LIMIT)
        {
            return Err(Error::QueueFull);
        }

        let data = self.pack(&mut next, &mut updates)?;
        updates.insert(META, Some(self.seal(META, &data)?));
        self.disk.commit(self.generation, updates)?;
        self.generation += 1;
        self.progress = next;
        Ok(())
    }
    fn make(
        &mut self,
        id: Id,
        epoch: u64,
        kind: Kind,
        covers: Option<u64>,
        body: &[u8],
        key: Key,
    ) -> Result<EncryptedItem, Error> {
        let context = Context {
            owner_id: self.owner,
            device_id: self.device,
            doc_id: id,
            item_id: self.random()?,
            epoch,
            kind,
            key_version: key.version,
            covers_up_to_seq: covers,
        };
        let ciphertext = payload::Ring::new(key.amk, key.version, &self.keys)
            .in_stream(self.stream)
            .seal_with_entropy(&context, body, &mut |b| self.entropy.fill(b))?;
        Ok(EncryptedItem {
            context,
            ciphertext,
        })
    }
}

/// Mailbox handles expire with the unlocked store.
#[derive(Clone)]
pub struct Mailbox(Weak<RefCell<Ledger>>);
impl Outbox for Mailbox {
    fn queued(&self) -> Result<Vec<Queued>, Error> {
        Ok(self
            .0
            .upgrade()
            .ok_or(Error::WrongMailbox)?
            .borrow()
            .progress
            .queue
            .iter()
            .map(|q| (**q).clone())
            .collect())
    }
}
impl Inbox for Mailbox {
    fn receive(&mut self, d: &Delivery) -> Result<bool, Error> {
        let shared = self.0.upgrade().ok_or(Error::WrongMailbox)?;
        let mut l = shared.borrow_mut();
        if d.item.context.owner_id != l.owner {
            return Err(Error::WrongOwner);
        }
        if d.seq == 0 || d.seq > i64::MAX as u64 {
            return Err(Error::InvalidSequence);
        }
        if d.seq <= l.progress.cursor {
            return Ok(false);
        }
        if let Some(prior) = l.progress.inbox.get(&d.seq) {
            if prior.item.context != d.item.context || prior.item.ciphertext != d.item.ciphertext {
                return Err(Error::InvalidSequence);
            }
            return Ok(false);
        }
        let mut next = l.progress.clone();
        next.inbox.insert(d.seq, Rc::new(d.clone()));
        l.commit(next, Updates::new())?;
        Ok(true)
    }
}

struct Cached {
    legacy_tags: bool,
    bytes: Vec<u8>,
    revision: u64,
    date: Option<JournalDateKey>,
    node: Option<Node>,
}
struct Staged {
    row: Cached,
    search: Option<search::Row>,
}
impl Cached {
    fn prepare(e: &Entry, revision: u64, bytes: Vec<u8>) -> Result<Staged, Error> {
        let (date, node) = if e.kind().map_err(invalid)? == "entry" {
            let date = dates::order_key(
                &e.entry_date().map_err(invalid)?,
                e.created_at().parse().map_err(|_| Error::InvalidDocument)?,
                e.id(),
            )
            .map_err(invalid)?;
            (
                Some(date),
                Some(Node {
                    parent: e.journal_parent().map_err(invalid)?,
                    deleted: e.is_deleted().map_err(invalid)?,
                }),
            )
        } else {
            (None, None)
        };
        Ok(Staged {
            row: Self {
                legacy_tags: e
                    .tags()
                    .map_err(invalid)?
                    .keys()
                    .any(|name| documents::tags::name_key(name).is_ok()),
                bytes,
                revision,
                date,
                node,
            },
            search: search::Row::project(e).map_err(invalid)?,
        })
    }
}
pub struct WebStore {
    label: String,
    ledger: Rc<RefCell<Ledger>>,
    replica: Replica,
    budget: Budget,
    rows: BTreeMap<Id, Cached>,
    index: search::Index,
    events: Events,
    modules: Option<BTreeMap<String, Self>>,
}
impl WebStore {
    pub fn open(
        disk: Rc<dyn Storage>,
        owner: Id,
        device: Id,
        amk: &[u8; 32],
        budget: Budget,
        entropy: Box<dyn EntropySource>,
    ) -> Result<Self, Error> {
        if owner == META || device == META {
            return Err(Error::InvalidIdentity);
        }
        Self::open_stream(disk, owner, device, amk, budget, entropy, None)
    }
    pub fn fill_entropy(&mut self, buf: &mut [u8]) -> Result<(), wire::Error> {
        self.ledger.borrow_mut().entropy.fill(buf)
    }
    pub fn account_id(&self) -> Id {
        self.ledger.borrow().owner
    }
    /// Tag documents have their own stream, cursor, local encryption domain and database.
    pub fn with_tags<T>(
        &mut self,
        disk: Rc<dyn Storage>,
        entropy: Box<dyn EntropySource>,
        run: impl FnOnce(&mut WebStore) -> crate::operations::Result<T>,
    ) -> crate::operations::Result<T> {
        self.with_module(crate::stream_v1::TAGS, disk, entropy, run)
    }
    pub fn module(
        &self,
        label: &str,
        disk: Rc<dyn Storage>,
        entropy: Box<dyn EntropySource>,
    ) -> crate::operations::Result<Self> {
        use crate::stream_v1::{CONTACTS, FINANCE, TAGS};
        if !matches!(label, TAGS | CONTACTS | FINANCE) {
            return Err("E_MODULE".into());
        }
        let store = Self::open_stream(
            disk,
            self.account_id(),
            self.replica.device_id,
            &*self.key(1).ok_or("E_LOCKED")?,
            self.budget,
            entropy,
            Some(label),
        )
        .map_err(open_error)?;
        self.refresh_module(store)
    }
    fn refresh_module(&self, mut store: Self) -> crate::operations::Result<Self> {
        for v in (store.version()..self.version()).map(|n| n + 1) {
            store
                .add_version(v, &*self.key(v).ok_or("E_LOCKED")?)
                .map_err(|_| "E_STORE")?;
        }
        if let Some(binding) = self.binding()
            && store.binding() != Some(binding)
        {
            store.save_binding(binding)?;
        }
        Ok(store)
    }
    /// Only for a session holding the exclusive lock on a fixed set of disks.
    pub fn enable_module_cache(&mut self) {
        self.modules.get_or_insert_with(BTreeMap::new);
    }
    pub fn cached_module(&self, label: &str) -> crate::operations::Result<&Self> {
        self.modules
            .as_ref()
            .and_then(|m| m.get(label))
            .ok_or_else(|| "E_MODULE".into())
    }
    pub fn take_module(
        &mut self,
        label: &str,
        disk: Rc<dyn Storage>,
        entropy: Box<dyn EntropySource>,
    ) -> crate::operations::Result<Self> {
        if let Some(m) = self.modules.as_mut().and_then(|all| all.remove(label)) {
            return self.refresh_module(m);
        }
        self.module(label, disk, entropy)
    }
    pub fn put_module(&mut self, mut module: Self) {
        for event in module.events.take() {
            self.events.push(event)
        }
        if let Some(all) = self.modules.as_mut() {
            all.insert(module.label.clone(), module);
        }
    }
    pub fn with_module<T>(
        &mut self,
        label: &str,
        disk: Rc<dyn Storage>,
        entropy: Box<dyn EntropySource>,
        run: impl FnOnce(&mut WebStore) -> crate::operations::Result<T>,
    ) -> crate::operations::Result<T> {
        let mut module = self.take_module(label, disk, entropy)?;
        let result = run(&mut module);
        self.put_module(module);
        result
    }
    fn open_stream(
        disk: Rc<dyn Storage>,
        owner: Id,
        device: Id,
        amk: &[u8; 32],
        budget: Budget,
        entropy: Box<dyn EntropySource>,
        module: Option<&str>,
    ) -> Result<Self, Error> {
        let stream = if let Some(label) = module {
            crate::stream_v1::module_id(amk, &owner, label)
        } else {
            owner
        };
        let (generation, mut rows) = disk.read()?;
        let mut ledger = Ledger {
            disk,
            generation,
            owner,
            stream,
            device,
            keys: BTreeMap::from([(1, Zeroizing::new(*amk))]),
            root: crate::amk_v1::hkdf_key(amk, Some(&stream), b"privatale/storage-web/v1"),
            entropy,
            progress: Progress::default(),
        };
        let migrate;
        if let Some(meta) = rows.remove(&META) {
            let meta = ledger.unseal(META, &meta)?;
            #[derive(Deserialize)]
            struct Version {
                layout: u32,
            }
            let version: Version =
                serde_json::from_slice(&meta).map_err(|_| Error::InvalidSchema)?;
            if version.layout > LAYOUT {
                return Err(Error::NewerLayout);
            }
            let mut p: Progress =
                serde_json::from_slice(&meta).map_err(|_| Error::InvalidSchema)?;
            if version.layout >= 2 {
                ledger.unpack(&mut p, &mut rows)?;
            } else if !p.pages.is_empty() {
                return Err(Error::InvalidSchema);
            }
            migrate = version.layout < LAYOUT;
            if p.queue_offset >= 16 || p.inbox_offset >= 16 || p.peer == 0 || p.peer == u64::MAX {
                return Err(Error::InvalidSchema);
            }
            for item in &p.versions {
                let c = &item.context;
                if c.owner_id != owner
                    || c.device_id != device
                    || c.key_version as usize != ledger.keys.len() + 1
                    || c.kind != Kind::Embedding
                {
                    return Err(Error::Crypto);
                }
                let base = crate::stream_v1::item_base(&ledger.root, &owner, &stream);
                let body = Zeroizing::new(wire::open(&base, c, &item.ciphertext).map_err(crypto)?);
                ledger.keys.insert(
                    c.key_version,
                    Zeroizing::new(body.as_slice().try_into().map_err(|_| Error::Crypto)?),
                );
            }
            if version.layout == 0 {
                p.digests = rows.iter().map(|(id, b)| (*id, crate::sha256(b))).collect();
            }
            let expected: BTreeMap<_, _> = p.digests.iter().copied().collect();
            if expected.len() != p.digests.len()
                || expected.len() != rows.len()
                || rows
                    .iter()
                    .any(|(id, b)| expected.get(id) != Some(&crate::sha256(b)))
            {
                return Err(Error::InvalidSchema);
            }
            ledger.progress = p;
        } else if generation == 0 && rows.is_empty() {
            let peer = u64::from_be_bytes(ledger.random()?[..8].try_into().unwrap());
            if peer == 0 || peer == u64::MAX {
                return Err(Error::EntropyUnavailable);
            }
            ledger.progress = Progress {
                peer,
                layout: LAYOUT,
                ..Default::default()
            };
            migrate = true;
        } else {
            return Err(Error::InvalidSchema);
        }
        let replica = Replica {
            device_id: device,
            peer_id: ledger.progress.peer,
        };
        let mut store = Self {
            ledger: Rc::new(RefCell::new(ledger)),
            label: module.unwrap_or(crate::stream_v1::JOURNAL).to_owned(),
            replica,
            budget,
            rows: BTreeMap::new(),
            index: search::Index::default(),
            events: Events::default(),
            modules: None,
        };
        for (id, bytes) in rows {
            let saved = store.decode(id, &bytes)?;
            let staged = Cached::prepare(&saved.entry, saved.revision, bytes)?;
            store.publish(id, Some(staged));
        }
        if migrate {
            let mut p = store.progress();
            p.layout = LAYOUT;
            store.commit(p)?;
        }
        Ok(store)
    }
    pub fn unsent_count(&self) -> usize {
        self.ledger.borrow().progress.queue.len()
    }
    pub fn uploads(&self) -> Vec<Rc<Upload>> {
        self.ledger.borrow().progress.uploads.clone()
    }
    pub fn complete_upload(&mut self, blob: Id) -> Result<(), Error> {
        let mut next = self.progress();
        next.uploads.retain(|u| u.blob != blob);
        self.commit(next)
    }
    pub fn attach_local(
        &mut self,
        e: &Entry,
        revision: u64,
        key: Key,
        upload: Upload,
    ) -> Result<(), Error> {
        let file = e
            .attachment(upload.attachment)
            .map_err(invalid)?
            .ok_or(Error::InvalidDocument)?;
        let (_, _, total) = crate::blob_v1::sizes(file.size).map_err(|_| Error::InvalidDocument)?;
        if file.deleted
            || file.blob_id != upload.blob
            || upload.document != e.id()
            || total != upload.total
            || upload.chunks.is_empty()
        {
            return Err(Error::InvalidDocument);
        }
        self.commit_local(e, Some(revision), key, Some(upload))
    }
    fn commit_local(
        &mut self,
        e: &Entry,
        expected: Option<u64>,
        key: Key,
        upload: Option<Upload>,
    ) -> Result<(), Error> {
        let id = e.id();
        if e.replica() != self.replica || id == META {
            return Err(Error::InvalidIdentity);
        }
        if self.is_retired(id)? {
            return Err(Error::WrongEpoch);
        }
        let old = self.load(id)?;
        if old.as_ref().map(|r| r.revision) != expected {
            return Err(Error::StaleRevision);
        }
        let version = if let Some(row) = old {
            if row.entry.epoch() != e.epoch() {
                return Err(Error::WrongEpoch);
            }
            let v = row.entry.version();
            if !matches!(
                v.partial_cmp(&e.version()),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            ) {
                return Err(Error::StaleRevision);
            }
            v
        } else {
            Default::default()
        };
        let mut p = self.progress();
        if let Some(upload) = upload {
            if p.uploads.len() >= QUEUE_LIMIT {
                return Err(Error::QueueFull);
            }
            if p.uploads.iter().any(|u| u.blob == upload.blob) {
                return Err(Error::InvalidIdentity);
            }
            p.uploads.push(Rc::new(upload));
        }
        if p.queue
            .iter()
            .any(|q| q.item.context.doc_id == id && q.item.context.kind == Kind::Epoch)
        {
            return Err(Error::Unseen);
        }
        if !p.forget.contains(&id) {
            let delta = e.changes_since(&version).map_err(invalid)?;
            let item = self.ledger.borrow_mut().make(
                id,
                e.epoch(),
                Kind::Change,
                None,
                &delta.bytes,
                key,
            )?;
            p.queue.push(Rc::new(Queued {
                item,
                base_seq: None,
                sent: false,
            }));
        }
        self.write(p, &[(id, Some(e))])
    }
    fn progress(&self) -> Progress {
        self.ledger.borrow().progress.clone()
    }
    fn commit(&mut self, next: Progress) -> Result<(), Error> {
        self.ledger.borrow_mut().commit(next, Updates::new())
    }
    pub fn key(&self, v: u32) -> Option<Zeroizing<[u8; 32]>> {
        self.ledger.borrow().keys.get(&v).cloned()
    }
    pub fn minimum_format(&self) -> u32 {
        self.ledger.borrow().progress.minimum_format
    }
    pub fn remember_format(&mut self, minimum: u32) -> Result<(), Error> {
        if self.minimum_format() > minimum {
            return Err(Error::InvalidSchema);
        }
        if self.minimum_format() == minimum {
            return Ok(());
        }
        let mut next = self.progress();
        next.minimum_format = minimum;
        self.commit(next)
    }
    pub fn version(&self) -> u32 {
        *self.ledger.borrow().keys.last_key_value().unwrap().0
    }
    pub fn recovery_recipient(&self) -> Option<(Id, [u8; 32])> {
        self.ledger.borrow().progress.recovery_recipient
    }
    pub fn save_recipient(&mut self, recipient: (Id, [u8; 32])) -> Result<(), Error> {
        let mut next = self.progress();
        next.recovery_recipient = Some(recipient);
        self.commit(next)
    }
    pub fn pending_revoke(&self) -> Option<Id> {
        self.ledger.borrow().progress.pending_revoke
    }
    pub fn set_pending_revoke(&mut self, id: Option<Id>) -> Result<(), Error> {
        let mut next = self.progress();
        next.pending_revoke = id;
        self.commit(next)
    }
    pub fn add_version(&mut self, version: u32, amk: &[u8; 32]) -> Result<(), Error> {
        let mut l = self.ledger.borrow_mut();
        if let Some(old) = l.keys.get(&version) {
            return if **old == *amk {
                Ok(())
            } else {
                Err(Error::Crypto)
            };
        }
        if version as usize != l.keys.len() + 1 {
            return Err(Error::MissingKey);
        }
        let root = l.root.clone();
        let id = l.device;
        let item = l.make(
            id,
            1,
            Kind::Embedding,
            None,
            amk,
            Key {
                amk: &root,
                version,
            },
        )?;
        let mut p = l.progress.clone();
        p.versions.push(item);
        l.commit(p, Updates::new())?;
        l.keys.insert(version, Zeroizing::new(*amk));
        Ok(())
    }
    pub fn mailbox(&self) -> Mailbox {
        Mailbox(Rc::downgrade(&self.ledger))
    }
    pub fn events(&mut self) -> &mut Events {
        &mut self.events
    }
    pub fn quarantine_count(&self) -> usize {
        self.ledger.borrow().progress.quarantine.len()
    }
    fn decode(&self, id: Id, bytes: &[u8]) -> Result<StoredEntry, Error> {
        let body = self.ledger.borrow().unseal(id, bytes)?;
        if body.len() < 16 {
            return Err(Error::InvalidDocument);
        }
        let revision = u64::from_be_bytes(body[..8].try_into().unwrap());
        let epoch = u64::from_be_bytes(body[8..16].try_into().unwrap());
        let entry = Entry::from_snapshot(
            &Packet {
                doc_id: id,
                epoch,
                bytes: body[16..].to_vec(),
            },
            self.replica,
            self.budget,
        )
        .map_err(invalid)?;
        Ok(StoredEntry { entry, revision })
    }
    fn publish(&mut self, id: Id, row: Option<Staged>) {
        if let Some(staged) = row {
            self.index.set(id, staged.search);
            self.rows.insert(id, staged.row);
        } else {
            self.index.set(id, None);
            self.rows.remove(&id);
        }
    }
    fn write(&mut self, mut next: Progress, changes: &[(Id, Option<&Entry>)]) -> Result<(), Error> {
        let mut updates = Updates::new();
        let mut staged = BTreeMap::new();
        for &(id, entry) in changes {
            if id == META || updates.contains_key(&id) {
                return Err(Error::InvalidDocument);
            }
            let value = if let Some(entry) = entry {
                if entry.id() != id {
                    return Err(Error::InvalidDocument);
                }
                let revision = self
                    .rows
                    .get(&id)
                    .map_or(0, |r| r.revision)
                    .checked_add(1)
                    .ok_or(Error::CounterExhausted)?;
                let p = entry.snapshot().map_err(invalid)?;
                if p.bytes.len() > self.budget.encoded_bytes {
                    return Err(Error::InvalidDocument);
                }
                let mut data = Zeroizing::new(revision.to_be_bytes().to_vec());
                data.extend(p.epoch.to_be_bytes());
                data.extend(p.bytes);
                let sealed = self.ledger.borrow_mut().seal(id, &data)?;
                Some(Cached::prepare(entry, revision, sealed)?)
            } else {
                None
            };
            updates.insert(id, value.as_ref().map(|s| s.row.bytes.clone()));
            staged.insert(id, value);
        }
        // Preserve the slot of edited snapshots so only their page changes.
        for (id, bytes) in &updates {
            let at = next.digests.iter().position(|(key, _)| key == id);
            match (at, bytes) {
                (Some(i), Some(b)) => next.digests[i].1 = crate::sha256(b),
                (Some(i), None) => {
                    next.digests.swap_remove(i);
                }
                (None, Some(b)) => next.digests.push((*id, crate::sha256(b))),
                (None, None) => {}
            }
        }
        self.ledger.borrow_mut().commit(next, updates)?;
        for (id, row) in staged {
            self.publish(id, row);
            self.events.changed(id, &self.label);
        }
        Ok(())
    }
}

impl RecordStore for WebStore {
    fn replica(&self) -> Replica {
        self.replica
    }
    fn budget(&self) -> Budget {
        self.budget
    }
    fn load(&self, id: Id) -> Result<Option<StoredEntry>, Error> {
        self.rows
            .get(&id)
            .map(|row| self.decode(id, &row.bytes))
            .transpose()
    }
    fn is_retired(&self, id: Id) -> Result<bool, Error> {
        Ok(self.ledger.borrow().progress.retired.contains(&id))
    }
    fn local_commit(&mut self, e: &Entry, expected: Option<u64>, key: Key) -> Result<(), Error> {
        self.commit_local(e, expected, key, None)
    }
    fn purge_confirmed(
        &mut self,
        id: Id,
        expected: u64,
        key: Key,
        now: u64,
        _discard: bool,
    ) -> Result<(), Error> {
        let row = self.checked(id, expected)?;
        if !matches!(
            row.entry.purge_eligibility(now, true).map_err(invalid)?,
            documents::PurgeEligibility::Ready(_)
        ) {
            return Err(Error::InvalidDocument);
        }
        let mut p = self.progress();
        // A pending delivery may be an unseen restore, a missing key or a
        // dependency. None is a positively classified refused/abandoned edit.
        // Never widen discard consent to cover unknown (including legacy) rows.
        if p.waiting(id) {
            return Err(Error::Unseen);
        }
        p.retire(id);
        let item =
            self.ledger
                .borrow_mut()
                .make(id, row.entry.epoch(), Kind::Purge, None, &[], key)?;
        p.queue.push(Rc::new(Queued {
            item,
            base_seq: None,
            sent: false,
        }));
        self.write(p, &[(id, None)])
    }
}
impl WebStore {
    fn checked(&self, id: Id, expected: u64) -> Result<StoredEntry, Error> {
        if self.is_retired(id)? {
            return Err(Error::WrongEpoch);
        }
        self.load(id)?
            .filter(|r| r.revision == expected)
            .ok_or(Error::StaleRevision)
    }
}
// The encrypted entry itself is the durable migration cursor. Publishing
// the converted revision removes all convertible names in the same commit.
impl crate::operations::tags::TagMigrationStore for WebStore {
    fn pending_tag_names(&self) -> Result<Vec<Id>, Error> {
        Ok(self
            .rows
            .iter()
            .filter(|(_, r)| r.legacy_tags)
            .map(|(&id, _)| id)
            .take(64)
            .collect())
    }
    fn commit_migrated_tags(
        &mut self,
        entry: &Entry,
        revision: u64,
        key: Key,
    ) -> Result<u64, Error> {
        self.local_commit(entry, Some(revision), key)?;
        Ok(self
            .rows
            .get(&entry.id())
            .ok_or(Error::InvalidDocument)?
            .revision)
    }
    fn finish_tag_names(&mut self, id: Id, revision: u64) -> Result<(), Error> {
        let row = self.rows.get(&id).ok_or(Error::InvalidDocument)?;
        if row.revision != revision {
            return Err(Error::StaleRevision);
        }
        if row.legacy_tags {
            return Err(Error::InvalidDocument);
        }
        Ok(())
    }
}
impl ModuleStore for WebStore {
    fn document_page(&self, after: Option<Id>) -> Result<Vec<Id>, Error> {
        Ok(self
            .rows
            .keys()
            .copied()
            .filter(|id| after.is_none_or(|a| *id > a))
            .take(64)
            .collect())
    }
}
impl Store for WebStore {
    fn is_local(&self) -> bool {
        false
    }
    fn journal_node(&self, id: Id) -> Result<Option<Node>, Error> {
        Ok(self.rows.get(&id).and_then(|r| r.node))
    }
    fn journal_date_page(
        &self,
        after: Option<&JournalDateKey>,
        since: Option<&str>,
        until: Option<&str>,
        undated: Option<bool>,
        legacy: bool,
        parent: Option<Id>,
    ) -> Result<Vec<JournalDateKey>, Error> {
        let mut selected = BTreeSet::new();
        for row in self.rows.values() {
            if let Some(mut key) = row.date.clone()
                && (parent.is_none() || row.node.is_some_and(|n| n.parent == parent))
                && (!legacy || key.0 == key.1 && key.0 != "~")
                && undated.is_none_or(|u| u == (key.0 == "~"))
                && since.is_none_or(|d| key.0 != "~" && key.1.as_str() >= d)
                && until.is_none_or(|d| key.0.as_str() <= d)
            {
                if legacy {
                    key.2 = 0
                }
                if after.is_some_and(|a| key <= *a) {
                    continue;
                }
                selected.insert(key);
                if selected.len() > 64 {
                    selected.pop_last();
                }
            }
        }
        Ok(selected.into_iter().collect())
    }
    fn search_query(&self, q: &Query, catalog: Option<&Catalog>) -> Result<Vec<Id>, Error> {
        self.index
            .query(q, catalog, |id| {
                self.load(id)
                    .ok()
                    .flatten()
                    .map(|r| r.entry)
                    .ok_or(documents::Error::InvalidSchema)
            })
            .map_err(invalid)
    }
    fn request_forget(&mut self, id: Id, expected: u64) -> Result<(), Error> {
        self.checked(id, expected)?;
        let mut p = self.progress();
        if p.waiting(id) {
            return Err(Error::Unseen);
        }
        p.forget.insert(id);
        self.commit(p)
    }
    fn forget_history(&mut self, _: Id, _: u64, _: Key) -> Result<(), Error> {
        Err(Error::WrongEpoch)
    }
    fn sync_review(&self, id: Id) -> Result<Option<SyncReview>, Error> {
        Ok(self.sync_reviews()?.into_iter().find(|r| r.document == id))
    }
    fn sync_reviews(&self) -> Result<Vec<SyncReview>, Error> {
        self.ledger
            .borrow()
            .progress
            .reviews
            .iter()
            .map(|d| {
                let id = d.item.context.doc_id;
                Ok(SyncReview {
                    document: id,
                    revision: self.rows.get(&id).ok_or(Error::InvalidDocument)?.revision,
                    sequence: d.seq,
                    purge: d.item.context.kind == Kind::Purge,
                })
            })
            .collect()
    }
}

impl WebStore {
    /// Automatic expiry may never override an unresolved edit or an attachment.
    pub fn purge_expired(&mut self, key: Key, now: u64) -> Result<(), Error> {
        let trash: Vec<_> = self
            .rows
            .iter()
            .filter(|(_, r)| r.node.is_some_and(|n| n.deleted))
            .map(|(&id, _)| id)
            .collect();
        for id in trash {
            let row = self.load(id)?.ok_or(Error::InvalidDocument)?;
            if self.ledger.borrow().progress.waiting(id)
                || !row.entry.attachments().map_err(invalid)?.is_empty()
            {
                continue;
            }
            if matches!(
                row.entry.purge_eligibility(now, false).map_err(invalid)?,
                documents::PurgeEligibility::Ready(_)
            ) {
                self.purge_confirmed(id, row.revision, key, now, false)?;
            }
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    const AMK: [u8; 32] = [4; 32];
    const KEY: Key = Key {
        amk: &AMK,
        version: 1,
    };
    fn open(disk: &Rc<MemoryStorage>) -> Result<WebStore, Error> {
        WebStore::open(
            disk.clone(),
            [1; 16],
            [2; 16],
            &AMK,
            Budget {
                encoded_bytes: 1_000_000,
                text_bytes: 100_000,
            },
            Box::new(crate::ports::OsEntropy),
        )
    }
    #[test]
    fn journal_and_tags_emit_the_registered_wire_headers() {
        let journal = open(&Rc::new(MemoryStorage::default())).unwrap();
        for (is_tags, type_id) in [(false, 4), (true, 5)] {
            let store = WebStore::open_stream(
                Rc::new(MemoryStorage::default()),
                [1; 16],
                [2; 16],
                &AMK,
                journal.budget(),
                Box::new(crate::ports::OsEntropy),
                is_tags.then_some(crate::stream_v1::TAGS),
            )
            .unwrap();
            let mut entry =
                Entry::create([9; 16], 1, store.replica(), store.budget(), 1, "", "").unwrap();
            if is_tags {
                crate::documents::tags::Tag::initialize(&mut entry, "Sample", None).unwrap();
            }
            let mut ledger = store.ledger.borrow_mut();
            let base = crate::stream_v1::item_base(&AMK, &ledger.owner, &ledger.stream);
            for (kind, covers) in [(Kind::Change, None), (Kind::Snapshot, Some(1))] {
                let packet = if kind == Kind::Change {
                    entry.changes_since(&Default::default()).unwrap()
                } else {
                    entry.snapshot().unwrap()
                };
                let item = ledger
                    .make([9; 16], 1, kind, covers, &packet.bytes, KEY)
                    .unwrap();
                // Inspect the plaintext before the shared decoder removes the header.
                // Two web clients alone would also agree on a missing header.
                let raw = payload::open_item(&base, &item.context, &item.ciphertext).unwrap();
                assert_eq!(
                    &raw[..10],
                    &[b'P', b'T', b'T', b'1', 0, type_id, 0, 1, 0, 1]
                );
                assert_eq!(&raw[10..], packet.bytes);
            }
        }
    }

    #[test]
    fn migrate_once_and_fail_closed_on_unknown_layout() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let id = [12; 16];
        let e = Entry::create(
            id,
            1,
            s.replica(),
            s.budget(),
            1,
            "2031-02-05",
            "old snapshot",
        )
        .unwrap();
        s.local_commit(&e, None, KEY).unwrap();
        let old = include_bytes!("../../../test-vectors/storage-web-v1/layout-0.json");
        let bytes = s.ledger.borrow_mut().seal(META, old).unwrap();
        let mut legacy = Updates::from([(META, Some(bytes))]);
        for page in s.progress().pages.values().flatten() {
            legacy.insert(page.0, None);
        }
        disk.commit(2, legacy).unwrap();
        let mut s = open(&disk).unwrap();
        let mut p = s.progress();
        assert_eq!((p.layout, p.peer, p.cursor, p.own), (LAYOUT, 91, 12, 7));
        let reopened = open(&disk).unwrap();
        assert_eq!(reopened.ledger.borrow().generation, 4);
        assert_eq!(
            reopened.load(id).unwrap().unwrap().entry.markdown(),
            "old snapshot"
        );
        assert_eq!(p.digests.len(), 1);
        p.layout = LAYOUT + 1;
        s.commit(p).unwrap();
        let image = disk.read().unwrap();
        assert!(matches!(open(&disk), Err(Error::NewerLayout)));
        assert_eq!(disk.read().unwrap(), image);
    }
    struct Reject(Rc<MemoryStorage>);
    impl Storage for Reject {
        fn read(&self) -> Result<(u64, Rows), Error> {
            self.0.read()
        }
        fn commit(&self, _: u64, _: Updates) -> Result<(), Error> {
            Err(Error::Io)
        }
    }

    #[test]
    fn layout_two_reorders_inbox_atomically_and_fifo_pages_survive_drain() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let mut state = s.progress();
        state.layout = 2;
        let mut legacy = Updates::new();
        let mut queue = Vec::new();
        let mut incoming = Vec::new();
        for seq in 1u64..=40 {
            let item = s
                .ledger
                .borrow_mut()
                .make([9; 16], 1, Kind::Change, None, b"offline", KEY)
                .unwrap();
            incoming.push((
                seq,
                Delivery {
                    seq,
                    item: item.clone(),
                },
            ));
            queue.push(Queued {
                item,
                base_seq: None,
                sent: false,
            });
        }
        incoming.reverse();
        for (name, blocks) in [
            (
                "queue",
                queue
                    .chunks(16)
                    .map(|row| serde_json::to_vec(row).unwrap())
                    .collect::<Vec<_>>(),
            ),
            (
                "inbox",
                incoming
                    .chunks(16)
                    .map(|row| serde_json::to_vec(row).unwrap())
                    .collect::<Vec<_>>(),
            ),
        ] {
            for data in blocks {
                let id = s.ledger.borrow_mut().random().unwrap();
                let sealed = s.ledger.borrow_mut().seal(id, &data).unwrap();
                state
                    .pages
                    .entry(name.into())
                    .or_default()
                    .push((id, crate::sha256(&sealed)));
                legacy.insert(id, Some(sealed));
            }
        }
        let data = serde_json::to_vec(&state).unwrap();
        legacy.insert(META, Some(s.ledger.borrow_mut().seal(META, &data).unwrap()));
        disk.commit(1, legacy).unwrap();
        let before = disk.read().unwrap();
        assert!(matches!(
            WebStore::open(
                Rc::new(Reject(disk.clone())),
                [1; 16],
                [2; 16],
                &AMK,
                s.budget(),
                Box::new(crate::ports::OsEntropy)
            ),
            Err(Error::Io)
        ));
        assert_eq!(disk.read().unwrap(), before);
        s = open(&disk).unwrap();
        for seq in 1..=40 {
            let mut p = s.progress();
            assert_eq!(p.layout, LAYOUT);
            assert!(p.queue[0].as_ref() == &queue[seq - 1]);
            assert!(p.inbox[&(seq as u64)].as_ref() == &incoming[40 - seq].1);
            let old = p.pages.clone();
            p.queue.remove(0);
            p.inbox.remove(&(seq as u64));
            s.commit(p).unwrap();
            s = open(&disk).unwrap();
            for label in ["queue", "inbox"] {
                let new = s.progress();
                let pages = new.pages.get(label).map_or(&[][..], Vec::as_slice);
                assert!(old[label].iter().skip(1).all(|page| pages.contains(page)));
            }
        }
        assert!(s.progress().pages.is_empty());
    }
    #[test]
    fn layout_one_migrates_atomically_with_unpushed_data() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let id = [8; 16];
        let entry = Entry::create(id, 1, s.replica(), s.budget(), 1, "", "offline").unwrap();
        s.local_commit(&entry, None, KEY).unwrap();
        let mut p = s.progress();
        p.layout = 1;
        let mut legacy = Updates::new();
        for (page, _) in std::mem::take(&mut p.pages).into_values().flatten() {
            legacy.insert(page, None);
        }
        let data = serde_json::to_vec(&p).unwrap();
        legacy.insert(META, Some(s.ledger.borrow_mut().seal(META, &data).unwrap()));
        disk.commit(2, legacy).unwrap();
        let before = disk.read().unwrap();
        assert!(matches!(
            WebStore::open(
                Rc::new(Reject(disk.clone())),
                [1; 16],
                [2; 16],
                &AMK,
                s.budget(),
                Box::new(crate::ports::OsEntropy)
            ),
            Err(Error::Io)
        ));
        assert_eq!(disk.read().unwrap(), before);
        let reopened = open(&disk).unwrap();
        assert_eq!(reopened.progress().layout, LAYOUT);
        assert!(reopened.progress().queue == p.queue);
        assert_eq!(
            reopened.load(id).unwrap().unwrap().entry.markdown(),
            "offline"
        );
        let page = reopened.progress().pages["queue"][0].0;
        disk.0.borrow_mut().1.get_mut(&page).unwrap()[13] ^= 1;
        assert!(open(&disk).is_err());
        disk.0.borrow_mut().1.remove(&page);
        assert!(open(&disk).is_err());
    }
    #[test]
    fn a_single_changed_counter_rewrites_only_one_data_page() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let mut p = s.progress();
        for i in 1u128..=10_000 {
            p.account_change(i.to_be_bytes(), 1, 1);
        }
        s.commit(p).unwrap();
        let before = disk.read().unwrap().1;
        let mut p = s.progress();
        p.account_change(199u128.to_be_bytes(), 2, 15);
        s.commit(p).unwrap();
        let after = disk.read().unwrap().1;
        assert_eq!(before.len(), after.len());
        assert_eq!(
            after
                .iter()
                .filter(|(id, bytes)| before.get(*id) != Some(*bytes))
                .count(),
            2
        );
        let restored = open(&disk).unwrap().progress();
        assert_eq!(restored.changes.len(), 10_000);
        assert_eq!(restored.changes[198], (199u128.to_be_bytes(), 2, 16, 2));
    }

    #[test]
    fn remembered_format_survives_reopen_and_never_rolls_back() {
        let disk = Rc::new(MemoryStorage::default());
        let mut store = open(&disk).unwrap();
        assert_eq!(store.minimum_format(), 0);
        let future = crate::format_v1::SUPPORTED + 1;
        store.remember_format(future).unwrap();
        let mut reopened = open(&disk).unwrap();
        assert_eq!(reopened.minimum_format(), future);
        assert_eq!(reopened.remember_format(0), Err(Error::InvalidSchema));
        assert_eq!(open(&disk).unwrap().minimum_format(), future);
    }
    #[test]
    fn explicit_discard_never_authorizes_purging_unseen_changes() {
        for bucket in ["pending", "inbox", "review", "checkpoint", "missing-key"] {
            let disk = Rc::new(MemoryStorage::default());
            let mut store = open(&disk).unwrap();
            let id = [8; 16];
            let mut e =
                Entry::create(id, 1, store.replica(), store.budget(), 1, "", "private").unwrap();
            e.mark_deleted(2).unwrap();
            store.local_commit(&e, None, KEY).unwrap();
            let rev = store.load(id).unwrap().unwrap().revision;
            let mut state = store.progress();
            let mut delivery = Delivery {
                seq: 1,
                item: state.queue[0].item.clone(),
            };
            if bucket == "missing-key" {
                delivery.item.context.key_version = 2;
            }
            match bucket {
                "pending" => state.pending.push(delivery),
                "review" => state.reviews.push(delivery),
                "checkpoint" => state.provisional.push(delivery),
                _ => {
                    state.inbox.insert(1, Rc::new(delivery));
                }
            }
            store.commit(state).unwrap();
            if bucket == "missing-key" {
                store.quarantine_next().unwrap();
            }
            let mut reopened = open(&disk).unwrap();
            let before = disk.read().unwrap();
            for discard in [false, true] {
                assert_eq!(
                    reopened.purge_confirmed(id, rev, KEY, 3, discard),
                    Err(Error::Unseen),
                    "{bucket}"
                );
                assert_eq!(disk.read().unwrap(), before);
                reopened = open(&disk).unwrap();
                assert_eq!(reopened.load(id).unwrap().unwrap().revision, rev);
            }
        }
    }
    #[test]
    fn full_outbox_rejects_writes_in_every_stream_without_events() {
        for label in [None, Some("tags"), Some("finance"), Some("contacts")] {
            let disk = Rc::new(MemoryStorage::default());
            let mut store = WebStore::open_stream(
                disk.clone(),
                [1; 16],
                [2; 16],
                &AMK,
                open(&Rc::new(MemoryStorage::default())).unwrap().budget(),
                Box::new(crate::ports::OsEntropy),
                label,
            )
            .unwrap();
            let e = Entry::create(
                [8; 16],
                1,
                store.replica(),
                store.budget(),
                1,
                "",
                "example",
            )
            .unwrap();
            let item = store
                .ledger
                .borrow_mut()
                .make(e.id(), 1, Kind::Change, None, b"example", KEY)
                .unwrap();
            let mut state = store.progress();
            let queued = Rc::new(Queued {
                item,
                base_seq: None,
                sent: false,
            });
            state.queue = vec![queued; QUEUE_LIMIT];
            store.ledger.borrow_mut().progress = state;
            let before = disk.read().unwrap();
            let error = store.local_commit(&e, None, KEY).unwrap_err();
            assert_eq!(error, Error::QueueFull, "{label:?}");
            assert_eq!(
                crate::operations::journal::store_code(error),
                crate::operations::Code::QUEUE_FULL
            );
            assert_eq!(before, disk.read().unwrap());
            assert!(store.events.take().is_empty());
        }
    }
    #[test]
    fn queue_pressure_does_not_consume_the_blocked_delivery() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let id = [8; 16];
        let entry = Entry::create(id, 1, s.replica(), s.budget(), 1, "", "waiting").unwrap();
        let change = entry.changes_since(&Default::default()).unwrap();
        let item = s
            .ledger
            .borrow_mut()
            .make(id, 1, Kind::Change, None, &change.bytes, KEY)
            .unwrap();
        let mut p = s.progress();
        p.pending = (1..=WAITING_LIMIT as u64)
            .map(|seq| Delivery {
                seq,
                item: item.clone(),
            })
            .collect();
        p.reviews.push(Delivery {
            seq: 1,
            item: item.clone(),
        });
        p.cursor = WAITING_LIMIT as u64;
        let seq = p.cursor + 1;
        p.inbox.insert(
            seq,
            Rc::new(Delivery {
                seq,
                item: item.clone(),
            }),
        );
        s.commit(p).unwrap();
        let image = disk.read().unwrap();
        assert_eq!(
            s.apply_next_at(&AMK, 1, 0).unwrap(),
            ApplyResult::PendingDependencies
        );
        assert_eq!(s.cursor().unwrap(), seq - 1);
        assert_eq!(image, disk.read().unwrap());
        let mut p = s.progress();
        let queued = Rc::new(Queued {
            item,
            base_seq: None,
            sent: false,
        });
        p.queue = vec![queued; QUEUE_LIMIT + 1];
        assert!(matches!(s.commit(p), Err(Error::QueueFull)));
        assert_eq!(image, disk.read().unwrap());
    }
    #[test]
    fn profile_key_versions_reopen_and_mailboxes_expire() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let mailbox = s.mailbox();
        let key = [33; 32];
        assert!(s.add_version(3, &key).is_err());
        s.add_version(2, &key).unwrap();
        s.with_tags(
            Rc::new(MemoryStorage::default()),
            Box::new(crate::ports::OsEntropy),
            |t| {
                assert_eq!(t.version(), 2);
                Ok(())
            },
        )
        .unwrap();
        drop(s);
        assert!(matches!(mailbox.queued(), Err(Error::WrongMailbox)));
        let reopened = open(&disk).unwrap();
        assert_eq!(reopened.version(), 2);
        assert_eq!(*reopened.key(2).unwrap(), key);
        assert!(
            disk.read()
                .unwrap()
                .1
                .values()
                .all(|b| !b.windows(key.len()).any(|w| w == key))
        );
    }
    #[test]
    fn failed_write_is_invisible_and_reopen_authenticates_all_rows() {
        let disk = Rc::new(MemoryStorage::default());
        let mut s = open(&disk).unwrap();
        let mut stale = open(&disk).unwrap();
        let id = [9; 16];
        let mut e = Entry::create(
            id,
            1,
            s.replica(),
            s.budget(),
            1,
            "2032-04-04",
            "searchable",
        )
        .unwrap();
        e.add_named_attachment(
            &documents::AttachmentSpec {
                id: [6; 16],
                blob_id: [8; 16],
                mime: "image/jpeg".into(),
                size: 3,
                created_at: 1,
                caption: "sensitive".into(),
                file_key: documents::FileKey::new([7; 32]),
            },
            Some("file-canary.jpg"),
        )
        .unwrap();
        s.local_commit(&e, None, KEY).unwrap();
        assert_eq!(s.events.take().len(), 1);
        let image = disk.read().unwrap();
        assert!(
            image
                .1
                .values()
                .all(|b| !b.windows(15).any(|w| w == b"file-canary.jpg"))
        );
        assert!(matches!(
            stale.local_commit(&e, None, KEY),
            Err(Error::StaleRevision)
        ));
        assert!(
            stale.load(id).unwrap().is_none()
                && stale.events.take().is_empty()
                && stale.mailbox().queued().unwrap().is_empty()
        );
        assert_eq!(disk.read().unwrap(), image);
        let reopened = open(&disk).unwrap();
        assert_eq!(reopened.mailbox().queued().unwrap().len(), 1);
        for term in ["canary", "sensitive"] {
            assert!(
                reopened
                    .search_query(&Query::parse(term).unwrap(), None)
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(
            reopened
                .search_query(&Query::parse("searchable").unwrap(), None)
                .unwrap(),
            [id]
        );
        disk.0.borrow_mut().1.get_mut(&id).unwrap()[15] ^= 1;
        assert!(open(&disk).is_err());
        disk.0.borrow_mut().1.remove(&id);
        assert!(open(&disk).is_err());
    }
}
