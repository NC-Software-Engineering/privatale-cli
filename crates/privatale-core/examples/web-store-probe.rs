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
//! Browser storage probe. The core seals SYNTHETIC journal records and keeps
//! them through a small storage port; the host stores opaque bytes only.
//! Unlocking reads every record back, opens it and builds the lists in memory.
//! Test-only ABI: the caller owns allocations and pointer/length pairs.
#![cfg(target_arch = "wasm32")]

use privatale_core::{
    amk_v1,
    documents::{Budget, DocumentId, Entry, Packet, Replica, dates, tree},
    sha256, sync_item_v1 as item,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// The password-sealed account key.
const KEYS: u32 = 0;
/// One sealed snapshot per document; the key is the document ID.
const SNAPSHOTS: u32 = 1;
/// Sealed changes not yet sent; the key is the document ID and a sequence number.
const OUTBOX: u32 = 2;
/// Rows of the interrupted-write check; the key is a generation and a row number.
const BATCHES: u32 = 3;
/// Sealed counters.
const META: u32 = 4;
/// One sealed row per document with what the lists show; the key is the document ID.
const LIST_ROWS: u32 = 5;
/// One sealed copy of the current text per document; the key is the document ID.
const TEXTS: u32 = 6;

const OWNER: [u8; 16] = [0x11; 16];
const DEVICE: [u8; 16] = [0x22; 16];
const BATCH_DOCUMENT: [u8; 16] = [0x33; 16];
const SEALED_KEY: [u8; 16] = [0x44; 16];
/// A day that the synthetic data gives to every tenth entry, so that a copy of
/// the stored files can be searched for it.
const CANARY_DAY: &str = "2031-07-19";
/// Larger than the largest record, so one row always fits.
const BUFFER: usize = 2 * 1024 * 1024;

type Res<T> = Result<T, &'static str>;

// The storage port. Tables hold opaque records in key order. Writes between
// `port_begin` and `port_commit` are applied together or not at all.
#[link(wasm_import_module = "./store-port.mjs")]
unsafe extern "C" {
    /// Fills the buffer from the browser's random source. Zero means success.
    fn port_entropy(out: *mut u8, len: u32) -> i32;
    /// Milliseconds on a clock that never goes back.
    fn port_now() -> f64;
    fn port_begin() -> i32;
    fn port_commit() -> i32;
    fn port_put(table: u32, key: *const u8, key_len: u32, value: *const u8, len: u32) -> i32;
    /// Copies the value and returns its length, or -1 when the key is absent.
    fn port_get(table: u32, key: *const u8, key_len: u32, out: *mut u8, cap: u32) -> i32;
    /// Copies rows that follow `after` in key order, as many as fit and at most
    /// `rows` when it is not zero. Each row is the key length, the value length
    /// (both u32 little-endian), the key and the value. Returns the bytes
    /// written; zero means there are no more rows.
    fn port_scan(
        table: u32,
        after: *const u8,
        after_len: u32,
        rows: u32,
        out: *mut u8,
        cap: u32,
    ) -> i32;
}

struct Store {
    buffer: Vec<u8>,
}

impl Store {
    fn new() -> Self {
        Self {
            buffer: vec![0; BUFFER],
        }
    }
    fn begin(&mut self) -> Res<()> {
        if unsafe { port_begin() } == 0 {
            Ok(())
        } else {
            Err("E_STORE_WRITE")
        }
    }
    fn commit(&mut self) -> Res<()> {
        if unsafe { port_commit() } == 0 {
            Ok(())
        } else {
            Err("E_STORE_WRITE")
        }
    }
    fn put(&mut self, table: u32, key: &[u8], value: &[u8]) -> Res<()> {
        let done = unsafe {
            port_put(
                table,
                key.as_ptr(),
                key.len() as u32,
                value.as_ptr(),
                value.len() as u32,
            )
        };
        if done == 0 {
            Ok(())
        } else {
            Err("E_STORE_WRITE")
        }
    }
    fn get(&mut self, table: u32, key: &[u8]) -> Res<Option<Vec<u8>>> {
        let length = unsafe {
            port_get(
                table,
                key.as_ptr(),
                key.len() as u32,
                self.buffer.as_mut_ptr(),
                self.buffer.len() as u32,
            )
        };
        match length {
            -1 => Ok(None),
            n if n >= 0 && n as usize <= self.buffer.len() => {
                Ok(Some(self.buffer[..n as usize].to_vec()))
            }
            _ => Err("E_STORE_READ"),
        }
    }
    /// Visits every row of the table in key order. `rows` limits how many rows
    /// one call to the host returns; zero lets the host fill the buffer.
    fn scan(
        &mut self,
        table: u32,
        rows: u32,
        mut visit: impl FnMut(&[u8], &[u8]) -> Res<()>,
    ) -> Res<u32> {
        let mut after = Vec::new();
        let mut calls = 0;
        loop {
            let written = unsafe {
                port_scan(
                    table,
                    after.as_ptr(),
                    after.len() as u32,
                    rows,
                    self.buffer.as_mut_ptr(),
                    self.buffer.len() as u32,
                )
            };
            calls += 1;
            if written == 0 {
                return Ok(calls);
            }
            if written < 0 || written as usize > self.buffer.len() {
                return Err("E_STORE_READ");
            }
            let data = &self.buffer[..written as usize];
            let mut at = 0;
            while at < data.len() {
                let key_len = length(data, at)?;
                let value_len = length(data, at + 4)?;
                let key = data.get(at + 8..at + 8 + key_len).ok_or("E_STORE_READ")?;
                let value = data
                    .get(at + 8 + key_len..at + 8 + key_len + value_len)
                    .ok_or("E_STORE_READ")?;
                visit(key, value)?;
                at += 8 + key_len + value_len;
                if at >= data.len() {
                    after = key.to_vec();
                }
            }
        }
    }
}

fn length(data: &[u8], at: usize) -> Res<usize> {
    let bytes = data.get(at..at + 4).ok_or("E_STORE_READ")?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
}

fn now() -> f64 {
    unsafe { port_now() }
}

/// No fallback when the browser gives no random bytes.
fn entropy<const N: usize>() -> Res<[u8; N]> {
    let mut bytes = [0; N];
    if unsafe { port_entropy(bytes.as_mut_ptr(), N as u32) } != 0 || bytes == [0; N] {
        return Err("E_ENTROPY");
    }
    Ok(bytes)
}

/// A stored record: the fields that the sync-item authentication covers and
/// that the table key does not give, followed by the sealed item.
fn seal(
    amk: &[u8; 32],
    doc_id: [u8; 16],
    kind: item::Kind,
    covers: Option<u64>,
    body: &[u8],
) -> Res<Vec<u8>> {
    let context = item::Context {
        owner_id: OWNER,
        doc_id,
        item_id: entropy()?,
        device_id: DEVICE,
        key_version: 1,
        kind,
        epoch: 1,
        covers_up_to_seq: covers,
    };
    let sealed = item::seal_with_nonce(amk, &context, &entropy()?, body).map_err(|_| "E_SEAL")?;
    let mut record = Vec::with_capacity(26 + sealed.len());
    record.extend_from_slice(&context.item_id);
    record.push(kind as u8);
    record.push(u8::from(covers.is_some()));
    record.extend_from_slice(&covers.unwrap_or(0).to_le_bytes());
    record.extend_from_slice(&sealed);
    Ok(record)
}

fn open(amk: &[u8; 32], doc_id: [u8; 16], record: &[u8]) -> Res<Vec<u8>> {
    if record.len() < 26 || record[17] > 1 {
        return Err("E_RECORD");
    }
    let covers = u64::from_le_bytes(record[18..26].try_into().unwrap());
    let context = item::Context {
        owner_id: OWNER,
        doc_id,
        item_id: record[..16].try_into().unwrap(),
        device_id: DEVICE,
        key_version: 1,
        kind: item::Kind::try_from(record[16]).map_err(|_| "E_RECORD")?,
        epoch: 1,
        covers_up_to_seq: (record[17] == 1).then_some(covers),
    };
    item::open(amk, &context, &record[26..]).map_err(|_| "E_OPEN")
}

/// Deterministic SYNTHETIC values only; never a source of keys or nonces.
struct Synthetic(u64);

impl Synthetic {
    fn new(index: u64, stream: u64) -> Self {
        let seed = (index + 1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(stream.wrapping_mul(0xD1B5_4A32_D192_ED03));
        Self(seed | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit
    }
}

fn document_id(index: u64) -> DocumentId {
    let mut source = Synthetic::new(index, 1);
    let mut id = [0; 16];
    id[..8].copy_from_slice(&source.next().to_be_bytes());
    id[8..].copy_from_slice(&source.next().to_be_bytes());
    id
}

fn words() -> Vec<String> {
    let latin = [
        "ka", "lo", "mi", "ne", "ru", "sa", "to", "vi", "an", "el", "or", "un",
    ];
    let cyrillic = [
        "ка", "ло", "ми", "не", "ру", "са", "то", "ви", "ан", "ел", "ор", "ун",
    ];
    let mut source = Synthetic::new(0, 2);
    (0..3000)
        .map(|n| {
            let parts = if n % 3 == 0 { &cyrillic } else { &latin };
            (0..2 + source.below(3))
                .map(|_| parts[source.below(12) as usize])
                .collect()
        })
        .collect()
}

/// Proleptic Gregorian day from days since 1970-01-01.
fn day(days: i64) -> String {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let of_era = shifted.rem_euclid(146_097);
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}

fn replica() -> Replica {
    Replica {
        device_id: DEVICE,
        peer_id: 7,
    }
}

/// One synthetic entry: most are short, some are long, some carry tags, a
/// parent, a history of edits or a tombstone. Returns the entry as stored in
/// its snapshot and, for every tenth entry, one later change.
fn synthetic(index: u64, canary: &str, words: &[String]) -> Res<(Vec<u8>, Option<Vec<u8>>, Entry)> {
    let mut source = Synthetic::new(index, 3);
    let size = match source.below(10) {
        0..6 => 200 + source.below(600),
        6..9 => 800 + source.below(1700),
        _ => 2500 + source.below(5500),
    } as usize;
    let mut text = format!("# {canary} ");
    for _ in 0..3 {
        text.push_str(&words[source.below(3000) as usize]);
        text.push(' ');
    }
    text.push_str("\n\n");
    while text.len() < size {
        text.push_str(&words[source.below(3000) as usize]);
        text.push(if source.below(12) == 0 { '\n' } else { ' ' });
    }
    let date = if index % 10 == 7 {
        CANARY_DAY.to_owned()
    } else {
        day(18_262 + source.below(2500) as i64)
    };
    let created = 1_700_000_000 + index * 600;
    let failed = |_| "E_DOCUMENT";
    let mut entry = Entry::create(
        document_id(index),
        1,
        replica(),
        budget(),
        created,
        &date,
        &text,
    )
    .map_err(failed)?;
    for _ in 0..source.below(4) {
        entry
            .set_tag(&format!("tag{}", source.below(40)), true)
            .map_err(failed)?;
    }
    if index.is_multiple_of(5) {
        entry
            .set_tag(&format!("tag {canary}"), true)
            .map_err(failed)?;
    }
    if index % 10 == 3 {
        entry
            .set_journal_parent(Some(document_id(index - 1)))
            .map_err(failed)?;
    }
    if source.below(5) == 0 {
        for _ in 0..1 + source.below(5) {
            let position = source.below(entry.markdown().chars().count() as u64) as usize;
            let word = format!(" {}", words[source.below(3000) as usize]);
            entry.splice(position, 0, &word).map_err(failed)?;
        }
    }
    if index % 33 == 5 {
        entry.mark_deleted(created + 86_400).map_err(failed)?;
    }
    let snapshot = entry.snapshot().map_err(failed)?.bytes;
    let change = if index % 10 == 9 {
        let version = entry.version();
        let end = entry.markdown().chars().count();
        entry
            .splice(end, 0, &format!("\n{canary} later"))
            .map_err(failed)?;
        Some(entry.changes_since(&version).map_err(failed)?.bytes)
    } else {
        None
    };
    Ok((snapshot, change, entry))
}

/// What the lists need from one entry.
struct Row {
    id: DocumentId,
    date: String,
    created: u64,
    title: String,
    deleted: bool,
    parent: Option<DocumentId>,
    tags: Vec<String>,
}

impl Row {
    fn sealed_body(&self) -> Vec<u8> {
        json!({
            "date": self.date, "created": self.created, "title": self.title,
            "deleted": self.deleted, "parent": self.parent.map(|id| id.to_vec()),
            "tags": self.tags,
        })
        .to_string()
        .into_bytes()
    }
    fn from_sealed_body(id: DocumentId, body: &[u8]) -> Res<Self> {
        let value: Value = serde_json::from_slice(body).map_err(|_| "E_RECORD")?;
        let parent = match &value["parent"] {
            Value::Null => None,
            Value::Array(bytes) if bytes.len() == 16 => {
                let mut parent = [0; 16];
                for (target, byte) in parent.iter_mut().zip(bytes) {
                    *target = byte.as_u64().filter(|&b| b < 256).ok_or("E_RECORD")? as u8;
                }
                Some(parent)
            }
            _ => return Err("E_RECORD"),
        };
        let tags = value["tags"]
            .as_array()
            .ok_or("E_RECORD")?
            .iter()
            .map(|tag| tag.as_str().map(str::to_owned).ok_or("E_RECORD"))
            .collect::<Res<_>>()?;
        Ok(Self {
            id,
            date: value["date"].as_str().ok_or("E_RECORD")?.to_owned(),
            created: value["created"].as_u64().ok_or("E_RECORD")?,
            title: value["title"].as_str().ok_or("E_RECORD")?.to_owned(),
            deleted: value["deleted"].as_bool().ok_or("E_RECORD")?,
            parent,
            tags,
        })
    }
}

fn row(entry: &Entry) -> Res<(Row, String)> {
    let failed = |_| "E_DOCUMENT";
    let text = entry.markdown();
    let title: String = text
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(120)
        .collect();
    let tags = entry
        .tags()
        .map_err(failed)?
        .into_iter()
        .filter_map(|(tag, present)| present.then_some(tag))
        .collect();
    let row = Row {
        id: entry.id(),
        date: entry.entry_date().map_err(failed)?,
        created: entry.created_at().parse().map_err(|_| "E_DOCUMENT")?,
        title,
        deleted: entry.is_deleted().map_err(failed)?,
        parent: entry.journal_parent().map_err(failed)?,
        tags,
    };
    Ok((row, text))
}

/// Order-independent sum of one digest per entry, so that the entries written
/// and the entries read back can be compared without keeping either list.
#[derive(Default)]
struct Digest([u64; 4]);

impl Digest {
    fn add(&mut self, row: &Row, text: &str) {
        let mut bytes = row.id.to_vec();
        bytes.extend_from_slice(row.date.as_bytes());
        bytes.extend_from_slice(&row.created.to_le_bytes());
        bytes.push(u8::from(row.deleted));
        bytes.extend_from_slice(&row.parent.unwrap_or_default());
        for tag in &row.tags {
            bytes.extend_from_slice(tag.as_bytes());
            bytes.push(0);
        }
        bytes.extend_from_slice(row.title.as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(text.as_bytes());
        let hash = sha256(&bytes);
        for (lane, part) in self.0.iter_mut().zip(hash.as_chunks::<8>().0) {
            *lane = lane.wrapping_add(u64::from_le_bytes(*part));
        }
    }
    fn hex(&self) -> String {
        self.0.iter().map(|lane| format!("{lane:016x}")).collect()
    }
}

/// The unlocked state: the account key and everything built from the records.
/// It stays alive after unlocking, as it would for the length of a session.
struct Session {
    amk: Zeroizing<[u8; 32]>,
    rows: Vec<Row>,
    order: Vec<u32>,
    calendar: BTreeMap<String, u32>,
    nodes: BTreeMap<DocumentId, tree::Node>,
    trash: Vec<u32>,
    tags: BTreeMap<String, Vec<u32>>,
    texts: Vec<String>,
    index: BTreeMap<String, Vec<u32>>,
}

static SESSION: Mutex<Option<Session>> = Mutex::new(None);
static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn text<'a>(input: &'a Value, name: &str) -> Res<&'a str> {
    input[name].as_str().ok_or("E_INPUT")
}

fn number(input: &Value, name: &str) -> Res<u64> {
    input[name].as_u64().ok_or("E_INPUT")
}

fn sealed_key_context() -> amk_v1::Context {
    amk_v1::Context {
        owner_id: OWNER,
        envelope_id: SEALED_KEY,
        amk_version: 1,
        format_version: 1,
    }
}

/// Creates the account key and stores it sealed with the password.
fn setup(input: &Value) -> Res<Value> {
    let amk = Zeroizing::new(entropy::<32>()?);
    let started = now();
    let sealed = amk_v1::password_seal_with_entropy(
        &sealed_key_context(),
        text(input, "password")?.as_bytes(),
        &amk,
        false,
        &mut |buf| {
            if unsafe { port_entropy(buf.as_mut_ptr(), buf.len() as u32) } == 0 {
                Ok(())
            } else {
                Err(privatale_core::sync_item_v1::Error::EntropyUnavailable)
            }
        },
    )
    .map_err(|_| "E_SEAL")?;
    let seal_ms = now() - started;
    let mut store = Store::new();
    store.begin()?;
    store.put(KEYS, b"amk", &sealed)?;
    store.commit()?;
    Ok(json!({ "sealMs": seal_ms }))
}

/// Reads the sealed account key and opens it with the password.
fn account_key(store: &mut Store, password: &str) -> Res<Zeroizing<[u8; 32]>> {
    let sealed = store.get(KEYS, b"amk")?.ok_or("E_NO_PROFILE")?;
    amk_v1::password_open(&sealed_key_context(), password.as_bytes(), &sealed)
        .map_err(|_| "E_PASSWORD")
}

/// Writes synthetic entries `start..start + count`, `batch` per transaction.
fn seed(input: &Value) -> Res<Value> {
    let mut store = Store::new();
    let amk = account_key(&mut store, text(input, "password")?)?;
    let canary = text(input, "canary")?;
    let (start, count) = (number(input, "start")?, number(input, "count")?);
    let batch = number(input, "batch")?.max(1);
    let words = words();
    let (mut digest, mut lists) = (Digest::default(), Digest::default());
    let (mut create, mut sealing, mut writing, mut bytes, mut changes) = (0.0, 0.0, 0.0, 0, 0);
    let (mut row_bytes, mut text_bytes) = (0, 0);
    let begun = now();
    for index in start..start + count {
        let at = now();
        let (snapshot, change, entry) = synthetic(index, canary, &words)?;
        let (row, text) = row(&entry)?;
        digest.add(&row, &text);
        lists.add(&row, "");
        let created = now();
        let record = seal(&amk, row.id, item::Kind::Snapshot, Some(0), &snapshot)?;
        let list_row = seal(
            &amk,
            row.id,
            item::Kind::Embedding,
            None,
            &row.sealed_body(),
        )?;
        let text_copy = seal(&amk, row.id, item::Kind::Embedding, None, text.as_bytes())?;
        let pending = change
            .map(|change| seal(&amk, row.id, item::Kind::Change, None, &change))
            .transpose()?;
        let sealed = now();
        if (index - start) % batch == 0 {
            store.begin()?;
        }
        store.put(SNAPSHOTS, &row.id, &record)?;
        store.put(LIST_ROWS, &row.id, &list_row)?;
        store.put(TEXTS, &row.id, &text_copy)?;
        bytes += record.len();
        row_bytes += list_row.len();
        text_bytes += text_copy.len();
        if let Some(pending) = pending {
            let mut key = row.id.to_vec();
            key.extend_from_slice(&1_u64.to_be_bytes());
            store.put(OUTBOX, &key, &pending)?;
            bytes += pending.len();
            changes += 1;
        }
        if (index - start) % batch == batch - 1 || index == start + count - 1 {
            store.commit()?;
        }
        create += created - at;
        sealing += sealed - created;
        writing += now() - sealed;
    }
    Ok(json!({
        "entries": count, "changes": changes, "recordBytes": bytes, "digest": digest.hex(),
        "listDigest": lists.hex(), "listRowBytes": row_bytes, "textCopyBytes": text_bytes,
        "ms": { "total": now() - begun, "create": create, "seal": sealing, "write": writing },
    }))
}

/// What unlocking has read from the store, before the lists are built.
#[derive(Default)]
struct Loaded {
    rows: Vec<Row>,
    texts: Vec<String>,
    record_bytes: usize,
    calls: u32,
    reading: f64,
    opening: f64,
    importing: f64,
}

/// Imports every snapshot and applies the changes not yet sent on top of it.
fn load_snapshots(store: &mut Store, amk: &[u8; 32], rows_per_call: u32) -> Res<Loaded> {
    let mut loaded = Loaded::default();
    let mut pending: BTreeMap<DocumentId, Vec<Vec<u8>>> = BTreeMap::new();
    let mut at = now();
    loaded.calls = store.scan(OUTBOX, rows_per_call, |key, record| {
        let id: DocumentId = key.get(..16).ok_or("E_RECORD")?.try_into().unwrap();
        let read = now();
        pending.entry(id).or_default().push(open(amk, id, record)?);
        loaded.reading += read - at;
        at = now();
        loaded.opening += at - read;
        Ok(())
    })?;
    at = now();
    loaded.calls += store.scan(SNAPSHOTS, rows_per_call, |key, record| {
        let id: DocumentId = key.try_into().map_err(|_| "E_RECORD")?;
        let read = now();
        let bytes = open(amk, id, record)?;
        let opened = now();
        let failed = |_| "E_DOCUMENT";
        let packet = |bytes| Packet {
            doc_id: id,
            epoch: 1,
            bytes,
        };
        let mut entry =
            Entry::from_snapshot(&packet(bytes), replica(), budget()).map_err(failed)?;
        for change in pending.remove(&id).unwrap_or_default() {
            entry.apply(&packet(change)).map_err(failed)?;
        }
        let (row, text) = row(&entry)?;
        loaded.rows.push(row);
        loaded.texts.push(text);
        loaded.record_bytes += record.len();
        loaded.reading += read - at;
        loaded.opening += opened - read;
        at = now();
        loaded.importing += at - opened;
        Ok(())
    })?;
    if !pending.is_empty() {
        return Err("E_ORPHAN_CHANGE");
    }
    Ok(loaded)
}

/// Opens the sealed list rows, and the sealed text copies when asked. No
/// document is imported.
fn load_rows(
    store: &mut Store,
    amk: &[u8; 32],
    rows_per_call: u32,
    with_texts: bool,
) -> Res<Loaded> {
    let mut loaded = Loaded::default();
    let mut at = now();
    loaded.calls = store.scan(LIST_ROWS, rows_per_call, |key, record| {
        let id: DocumentId = key.try_into().map_err(|_| "E_RECORD")?;
        let read = now();
        let body = open(amk, id, record)?;
        let opened = now();
        loaded.rows.push(Row::from_sealed_body(id, &body)?);
        loaded.record_bytes += record.len();
        loaded.reading += read - at;
        loaded.opening += opened - read;
        at = now();
        loaded.importing += at - opened;
        Ok(())
    })?;
    if with_texts {
        at = now();
        loaded.calls += store.scan(TEXTS, rows_per_call, |key, record| {
            let id: DocumentId = key.try_into().map_err(|_| "E_RECORD")?;
            let read = now();
            // Both tables are read in key order, so the texts line up with the rows.
            if loaded.rows.get(loaded.texts.len()).map(|row| row.id) != Some(id) {
                return Err("E_RECORD");
            }
            let text = String::from_utf8(open(amk, id, record)?).map_err(|_| "E_RECORD")?;
            loaded.texts.push(text);
            loaded.record_bytes += record.len();
            loaded.reading += read - at;
            at = now();
            loaded.opening += at - read;
            Ok(())
        })?;
        if loaded.texts.len() != loaded.rows.len() {
            return Err("E_RECORD");
        }
    }
    Ok(loaded)
}

/// Opens the account key, reads the records and builds the lists in memory.
/// `source` says what the lists are built from: every imported snapshot
/// (`snapshots`), the sealed list rows (`rows`), or those rows and the sealed
/// text copies (`rows+texts`).
fn unlock(input: &Value) -> Res<Value> {
    let rows_per_call = number(input, "rowsPerCall")? as u32;
    let with_index = input["index"].as_bool().ok_or("E_INPUT")?;
    let with_digest = input["digest"].as_bool().ok_or("E_INPUT")?;
    let mut store = Store::new();
    let begun = now();
    let amk = account_key(&mut store, text(input, "password")?)?;
    let key_ms = now() - begun;
    let loaded = match text(input, "source")? {
        "snapshots" => load_snapshots(&mut store, &amk, rows_per_call)?,
        "rows" => load_rows(&mut store, &amk, rows_per_call, false)?,
        "rows+texts" => load_rows(&mut store, &amk, rows_per_call, true)?,
        _ => return Err("E_INPUT"),
    };
    let Loaded { rows, texts, .. } = loaded;

    // The journal list, the calendar, the tree, the trash and the tag lists.
    let listing = now();
    let mut keys = Vec::with_capacity(rows.len());
    for (number, row) in rows.iter().enumerate() {
        let key = dates::order_key(&row.date, row.created, row.id).map_err(|_| "E_DOCUMENT")?;
        keys.push((key, number as u32));
    }
    keys.sort();
    let order: Vec<u32> = keys.into_iter().map(|(_, number)| number).collect();
    let mut calendar = BTreeMap::new();
    let mut nodes = BTreeMap::new();
    let mut trash = Vec::new();
    let mut tags: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (number, row) in rows.iter().enumerate() {
        nodes.insert(
            row.id,
            tree::Node {
                parent: row.parent,
                deleted: row.deleted,
            },
        );
        if row.deleted {
            trash.push(number as u32);
            continue;
        }
        *calendar.entry(row.date.clone()).or_insert(0) += 1;
        for tag in &row.tags {
            tags.entry(tag.clone()).or_default().push(number as u32);
        }
    }
    let lists_ms = now() - listing;

    // The whole tree at once is the upper bound; a screen asks for one page.
    let walking = now();
    let visible: BTreeSet<DocumentId> = rows.iter().filter(|r| !r.deleted).map(|r| r.id).collect();
    let tree_rows = tree::page(&nodes, &visible);
    let children = tree_rows.iter().filter(|row| row.depth > 0).count();
    let tree_ms = now() - walking;

    // A plain word index stands in for the search index, which is specified later.
    let indexing = now();
    let mut index: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    if with_index {
        for (number, text) in texts.iter().enumerate() {
            for word in text.split(|c: char| !c.is_alphanumeric()) {
                if word.is_empty() {
                    continue;
                }
                let list = index.entry(word.to_lowercase()).or_default();
                if list.last() != Some(&(number as u32)) {
                    list.push(number as u32);
                }
            }
        }
    }
    let index_ms = now() - indexing;
    let total = now() - begun;

    // Outside the timing: what was read is compared with what was written.
    let (mut digest, mut lists) = (Digest::default(), Digest::default());
    if with_digest {
        for (number, row) in rows.iter().enumerate() {
            lists.add(row, "");
            if let Some(text) = texts.get(number) {
                digest.add(row, text);
            }
        }
    }
    let first = order.first().map(|&number| &rows[number as usize]);
    let report = json!({
        "entries": rows.len(), "trash": trash.len(), "days": calendar.len(),
        "tags": tags.len(), "children": children, "words": index.len(),
        "textBytes": texts.iter().map(String::len).sum::<usize>(),
        "recordBytes": loaded.record_bytes, "portCalls": loaded.calls,
        "firstDate": first.map(|row| row.date.clone()),
        "firstTitleChars": first.map(|row| row.title.chars().count()),
        "listDigest": with_digest.then(|| lists.hex()),
        "digest": (with_digest && !texts.is_empty()).then(|| digest.hex()),
        "ms": {
            "key": key_ms, "read": loaded.reading, "open": loaded.opening,
            "import": loaded.importing, "lists": lists_ms, "tree": tree_ms,
            "index": index_ms, "total": total,
        },
    });
    *SESSION.lock().unwrap() = Some(Session {
        amk,
        rows,
        order,
        calendar,
        nodes,
        trash,
        tags,
        texts,
        index,
    });
    Ok(report)
}

/// Where the time of importing one snapshot goes: the document library alone,
/// the whole of `Entry::from_snapshot`, and reading the fields of the lists.
fn profile(input: &Value) -> Res<Value> {
    let mut store = Store::new();
    let amk = account_key(&mut store, text(input, "password")?)?;
    let (mut library, mut entry_ms, mut fields, mut count) = (0.0, 0.0, 0.0, 0);
    store.scan(SNAPSHOTS, 0, |key, record| {
        let id: DocumentId = key.try_into().map_err(|_| "E_RECORD")?;
        let bytes = open(&amk, id, record)?;
        let at = now();
        let document = loro::LoroDoc::new();
        document.import(&bytes).map_err(|_| "E_DOCUMENT")?;
        drop(document);
        let imported = now();
        let packet = Packet {
            doc_id: id,
            epoch: 1,
            bytes,
        };
        let entry = Entry::from_snapshot(&packet, replica(), budget()).map_err(|_| "E_DOCUMENT")?;
        let built = now();
        row(&entry)?;
        library += imported - at;
        entry_ms += built - imported;
        fields += now() - built;
        count += 1;
        Ok(())
    })?;
    Ok(
        json!({ "entries": count, "ms": { "library": library, "entry": entry_ms, "fields": fields } }),
    )
}

/// Reads, opens and imports single entries by ID, as opening them on screen would.
fn read(input: &Value) -> Res<Value> {
    let guard = SESSION.lock().unwrap();
    let session = guard.as_ref().ok_or("E_LOCKED")?;
    let mut store = Store::new();
    let count = number(input, "count")?.min(session.rows.len() as u64);
    let mut source = Synthetic::new(count, 4);
    let mut longest: f64 = 0.0;
    let begun = now();
    for _ in 0..count {
        let at = now();
        let id = session.rows[source.below(session.rows.len() as u64) as usize].id;
        let record = store.get(SNAPSHOTS, &id)?.ok_or("E_NOT_FOUND")?;
        let packet = Packet {
            doc_id: id,
            epoch: 1,
            bytes: open(&session.amk, id, &record)?,
        };
        Entry::from_snapshot(&packet, replica(), budget()).map_err(|_| "E_DOCUMENT")?;
        longest = longest.max(now() - at);
    }
    Ok(json!({ "count": count, "ms": now() - begun, "longestMs": longest }))
}

/// What the unlocked session holds, for the memory report.
fn held(_: &Value) -> Res<Value> {
    let guard = SESSION.lock().unwrap();
    let session = guard.as_ref().ok_or("E_LOCKED")?;
    Ok(json!({
        "entries": session.rows.len(), "listed": session.order.len(),
        "days": session.calendar.len(), "nodes": session.nodes.len(),
        "trash": session.trash.len(), "tags": session.tags.len(),
        "textBytes": session.texts.iter().map(String::len).sum::<usize>(),
        "words": session.index.len(),
        "postings": session.index.values().map(Vec::len).sum::<usize>(),
    }))
}

fn generation_key(generation: u64, row: u32) -> [u8; 12] {
    let mut key = [0; 12];
    key[..8].copy_from_slice(&generation.to_be_bytes());
    key[8..].copy_from_slice(&row.to_be_bytes());
    key
}

/// Writes generations without end: each transaction holds `rows` rows and the
/// counter that names the generation. The check stops the browser at an
/// arbitrary moment; `generations` only bounds a run that is never stopped.
fn append(input: &Value) -> Res<Value> {
    let mut store = Store::new();
    let amk = account_key(&mut store, text(input, "password")?)?;
    let canary = text(input, "canary")?;
    let (rows, size) = (
        number(input, "rows")? as u32,
        number(input, "bytes")? as usize,
    );
    let first = stored_generation(&mut store, &amk)? + 1;
    let last = first + number(input, "generations")?;
    for generation in first..last {
        store.begin()?;
        for row in 0..rows {
            let mut body = format!("{canary} generation {generation} row {row} ").into_bytes();
            body.resize(size.max(body.len()), b'.');
            body[..8].copy_from_slice(&generation.to_le_bytes());
            let record = seal(&amk, BATCH_DOCUMENT, item::Kind::Change, None, &body)?;
            store.put(BATCHES, &generation_key(generation, row), &record)?;
        }
        let counter = seal(
            &amk,
            BATCH_DOCUMENT,
            item::Kind::Change,
            None,
            &generation.to_le_bytes(),
        )?;
        store.put(META, b"generation", &counter)?;
        store.commit()?;
    }
    Ok(json!({ "generation": last - 1 }))
}

fn stored_generation(store: &mut Store, amk: &[u8; 32]) -> Res<u64> {
    let Some(record) = store.get(META, b"generation")? else {
        return Ok(0);
    };
    let body = open(amk, BATCH_DOCUMENT, &record)?;
    Ok(u64::from_le_bytes(body.try_into().map_err(|_| "E_RECORD")?))
}

/// After a restart: every generation up to the stored counter is complete and
/// nothing of a later generation is visible.
fn generations(input: &Value) -> Res<Value> {
    let mut store = Store::new();
    let amk = account_key(&mut store, text(input, "password")?)?;
    let rows = number(input, "rows")? as u32;
    let stored = stored_generation(&mut store, &amk)?;
    let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
    let mut wrong = 0;
    store.scan(BATCHES, 0, |key, record| {
        let generation = u64::from_be_bytes(key.get(..8).ok_or("E_RECORD")?.try_into().unwrap());
        let body = open(&amk, BATCH_DOCUMENT, record)?;
        if body.get(..8) != Some(&generation.to_le_bytes()[..]) {
            wrong += 1;
        }
        *counts.entry(generation).or_insert(0) += 1;
        Ok(())
    })?;
    let partial = counts.values().filter(|&&count| count != rows).count();
    let beyond = counts
        .keys()
        .filter(|&&generation| generation > stored)
        .count();
    let missing = (1..=stored)
        .filter(|generation| !counts.contains_key(generation))
        .count();
    Ok(json!({
        "generation": stored, "rows": counts.values().sum::<u32>(),
        "partial": partial, "beyond": beyond, "missing": missing, "wrong": wrong,
    }))
}

/// One password key derivation with the approved memory and the given time cost.
fn derive(input: &Value) -> Res<Value> {
    let cost = number(input, "t")? as u32;
    let started = now();
    amk_v1::password_key(
        &sealed_key_context(),
        text(input, "password")?.as_bytes(),
        &[5; 16],
        cost,
    )
    .map_err(|_| "E_INPUT")?;
    Ok(json!({ "mKiB": 65536, "t": cost, "p": 1, "ms": now() - started }))
}

fn lock(_: &Value) -> Res<Value> {
    *SESSION.lock().unwrap() = None;
    Ok(json!({}))
}

#[unsafe(no_mangle)]
pub extern "C" fn probe_alloc(length: u32) -> *mut u8 {
    assert!(length <= 65_536);
    Box::into_raw(vec![0u8; length as usize].into_boxed_slice()).cast()
}

/// # Safety
/// Pointer/length must be an outstanding allocation returned by probe_alloc.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn probe_free(pointer: *mut u8, length: u32) {
    unsafe {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
            pointer,
            length as usize,
        )))
    }
}

/// Runs one named step with JSON input and leaves a JSON report for
/// `probe_output`. Returns the report length.
///
/// # Safety
/// Pointer/length must refer to initialized bytes within a live probe_alloc buffer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn probe_run(pointer: *const u8, length: u32) -> u32 {
    let bytes = unsafe { std::slice::from_raw_parts(pointer, length as usize) };
    let result = serde_json::from_slice::<Value>(bytes)
        .map_err(|_| "E_INPUT")
        .and_then(|input| {
            let step = match text(&input, "step")? {
                "setup" => setup,
                "seed" => seed,
                "unlock" => unlock,
                "profile" => profile,
                "read" => read,
                "held" => held,
                "append" => append,
                "generations" => generations,
                "derive" => derive,
                "lock" => lock,
                _ => return Err("E_INPUT"),
            };
            step(&input)
        });
    let report = match result {
        Ok(report) => json!({ "ok": true, "result": report }),
        Err(code) => json!({ "ok": false, "error": code }),
    };
    let mut output = OUTPUT.lock().unwrap();
    *output = report.to_string().into_bytes();
    output.len() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn probe_output() -> *const u8 {
    OUTPUT.lock().unwrap().as_ptr()
}
