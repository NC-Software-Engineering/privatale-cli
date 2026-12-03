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
#![cfg(all(feature = "documents", target_os = "linux"))]

use std::{
    cell::Cell,
    io::{self, Cursor, Read, Write},
    rc::Rc,
};

use privatale_core::{
    backup_v1::{
        BackupSource, BackupStage, Blob, Document, Error, Manifest, RestoreStage, decode, encode,
        restore,
    },
    blob_v1,
    documents::{AttachmentSpec, Budget, Entry, FileKey, Replica},
    recovery_v1::{BackupWriterKeys, writer_keys},
};

const CODE: [u8; 32] = [91; 32];
const CODE_ID: [u8; 16] = [37; 16];
const OWNER: [u8; 16] = [52; 16];
const DOC_ID: [u8; 16] = [71; 16];
const BLOB_ID: [u8; 16] = [7; 16];
const EPOCH: u64 = 2;
const HEADER_LEN: usize = 53;
const RECORD_LEN: usize = 65536;

// Test-only adapter for the Linux OS random source.
struct TestRandom;
impl rand_core::TryRng for TestRandom {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }
    fn try_fill_bytes(&mut self, buf: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(buf).expect("operating system randomness");
        Ok(())
    }
}
impl rand_core::TryCryptoRng for TestRandom {}

struct Source {
    manifest: Manifest,
    snapshots: Vec<Vec<u8>>,
    ciphertext: Vec<u8>,
    generated_blob: Option<u64>,
}
impl Source {
    fn empty() -> Self {
        Self {
            manifest: Manifest {
                owner: OWNER,
                created_at: 100,
                modules: vec!["journal".into()],
                documents: Vec::new(),
                blobs: Vec::new(),
            },
            snapshots: Vec::new(),
            ciphertext: Vec::new(),
            generated_blob: None,
        }
    }

    fn journal() -> Self {
        Self::journal_with_media(b"synthetic attachment")
    }

    fn journal_with_media(mut body: &[u8]) -> Self {
        let key = [11; 32];
        let mut entry = Entry::create(
            DOC_ID,
            EPOCH,
            actor(),
            budget(),
            100,
            "2026-11-12",
            "a synthetic journal",
        )
        .unwrap();
        entry
            .add_attachment(&AttachmentSpec {
                id: [8; 16],
                blob_id: BLOB_ID,
                mime: "image/png".into(),
                size: body.len() as u64,
                created_at: 100,
                caption: "test attachment".into(),
                file_key: FileKey::new(key),
            })
            .unwrap();
        let snapshot = entry.snapshot().unwrap().bytes;
        let context = blob_v1::Context::Media {
            owner_id: OWNER,
            doc_id: DOC_ID,
            blob_id: BLOB_ID,
            format_version: 1,
        };
        let mut media = blob_v1::Encoder::new(context, &key, body.len() as u64).unwrap();
        let mut ciphertext = media.header().to_vec();
        for _ in 0..blob_v1::sizes(body.len() as u64).unwrap().1 {
            let (part, rest) = body.split_at(media.next_body_len().unwrap());
            ciphertext.extend(media.next(part).unwrap());
            body = rest;
        }
        media.finish().unwrap();
        let mut source = Self::empty();
        source.manifest.documents.push(Document {
            module: "journal".into(),
            id: DOC_ID,
            epoch: EPOCH,
            size: snapshot.len() as u64,
        });
        source.manifest.blobs.push(Blob {
            module: "journal".into(),
            doc_id: DOC_ID,
            id: BLOB_ID,
            size: Some(ciphertext.len() as u64),
        });
        source.snapshots.push(snapshot);
        source.ciphertext = ciphertext;
        source
    }

    fn generated(size: u64) -> Self {
        let mut source = Self::journal();
        source.generated_blob = Some(size);
        source.manifest.blobs[0].size = Some(size);
        source
    }
}

fn actor() -> Replica {
    Replica {
        device_id: [1; 16],
        peer_id: 1,
    }
}
fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}

impl BackupSource for Source {
    fn manifest(&mut self) -> Result<Manifest, Error> {
        Ok(self.manifest.clone())
    }
    fn document(&mut self, doc: &Document) -> Result<Box<dyn Read + '_>, Error> {
        let index = self
            .manifest
            .documents
            .iter()
            .position(|item| item == doc)
            .ok_or(Error::Source)?;
        Ok(Box::new(self.snapshots[index].as_slice()))
    }
    fn blob(&mut self, blob: &Blob) -> Result<Box<dyn Read + '_>, Error> {
        if blob.id != BLOB_ID || blob.size.is_none() {
            return Err(Error::Source);
        }
        match self.generated_blob {
            Some(size) => Ok(Box::new(io::repeat(0xa7).take(size))),
            None => Ok(Box::new(self.ciphertext.as_slice())),
        }
    }
}

#[derive(Default)]
struct Stage {
    published: Rc<Cell<bool>>,
    snapshots: Vec<Vec<u8>>,
    ciphertexts: Vec<Vec<u8>>,
}
impl BackupStage for Stage {
    type Output = (Manifest, Vec<Vec<u8>>, Vec<Vec<u8>>);
    fn document(&mut self, _: &Document, data: &mut dyn Read) -> Result<(), Error> {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes).map_err(Error::Io)?;
        self.snapshots.push(bytes);
        Ok(())
    }
    fn blob(&mut self, _: &Blob, data: &mut dyn Read) -> Result<(), Error> {
        let mut bytes = Vec::new();
        data.read_to_end(&mut bytes).map_err(Error::Io)?;
        self.ciphertexts.push(bytes);
        Ok(())
    }
    fn commit(self, manifest: Manifest) -> Result<Self::Output, Error> {
        self.published.set(true);
        Ok((manifest, self.snapshots, self.ciphertexts))
    }
}

fn write_archive(
    out: impl Write,
    source: &mut Source,
    keys: &BackupWriterKeys,
) -> Result<(), Error> {
    encode(out, source, &CODE_ID, keys, &mut TestRandom)
}
fn archive(source: &mut Source) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_archive(&mut bytes, source, &writer_keys(&CODE, &CODE_ID).unwrap()).unwrap();
    bytes
}
fn round_trip(source: &mut Source) {
    let bytes = archive(source);
    assert_eq!(&bytes[..4], b"PTB1");
    assert!(!bytes.windows(16).any(|window| window == OWNER));
    let (manifest, snapshots, blobs) = decode(Cursor::new(bytes), &CODE, Stage::default()).unwrap();
    assert_eq!(manifest, source.manifest);
    assert_eq!(snapshots, source.snapshots);
    let expected: Vec<_> = source
        .manifest
        .blobs
        .iter()
        .filter_map(|b| b.size.map(|_| source.ciphertext.clone()))
        .collect();
    assert_eq!(blobs, expected);
}

#[test]
fn empty_profile_round_trip() {
    round_trip(&mut Source::empty());
}

#[test]
fn journal_and_encrypted_attachment_round_trip() {
    round_trip(&mut Source::journal());
}

#[test]
fn multiple_modules_and_missing_blob_round_trip() {
    let mut source = Source::journal();
    let mut contact = Entry::create(DOC_ID, 1, actor(), budget(), 120, "2026-11-12", "").unwrap();
    contact
        .append_module_values(&[(
            "1234567890abcdef1234567890abcdef",
            r#"{"field":"name","value":"synthetic contact","replaces":[]}"#,
        )])
        .unwrap();
    let snapshot = contact.snapshot().unwrap().bytes;
    source.manifest.modules.insert(0, "contacts".into());
    // Document IDs are namespaced by module.
    source.manifest.documents.insert(
        0,
        Document {
            module: "contacts".into(),
            id: DOC_ID,
            epoch: 1,
            size: snapshot.len() as u64,
        },
    );
    source.snapshots.insert(0, snapshot);
    source.manifest.blobs[0].size = None;
    round_trip(&mut source);
}

#[test]
fn sensitive_field_survives_backup_and_stays_out_of_restricted_text() {
    use privatale_core::documents::{Packet, TextAudience, contacts};
    use privatale_core::stream_v1::{CONTACTS, FieldDescriptor, ModuleFields};

    let rules = ModuleFields {
        email: FieldDescriptor { sensitive: true },
        ..Default::default()
    };
    let mut entry = Entry::create(DOC_ID, EPOCH, actor(), budget(), 120, "", "").unwrap();
    let canary = "sensitive-email-canary";
    for (id, field, value) in [
        (2, contacts::Field::Name, "Public"),
        (3, contacts::Field::Email, canary),
    ] {
        contacts::append(
            &mut entry,
            &format!("{id:032x}"),
            field,
            value,
            Default::default(),
        )
        .unwrap();
    }
    let mut source = Source::empty();
    let packet = entry.snapshot().unwrap();
    source.manifest.modules.insert(0, CONTACTS.into());
    source.manifest.documents.push(Document {
        module: CONTACTS.into(),
        id: DOC_ID,
        epoch: EPOCH,
        size: packet.bytes.len() as u64,
    });
    source.snapshots.push(packet.bytes);
    struct ContactRestore(Option<Packet>);
    impl RestoreStage for ContactRestore {
        type Output = Packet;
        type BlobWriter = io::Sink;
        fn document(&mut self, doc: &Document, entry: &Entry) -> Result<(), Error> {
            assert_eq!(doc.module, CONTACTS);
            self.0 = Some(entry.snapshot().unwrap());
            Ok(())
        }
        fn open_blob(&mut self, _: &Blob) -> Result<io::Sink, Error> {
            unreachable!("fixture has no blobs")
        }
        fn finish_blob(&mut self, _: &Blob, _: io::Sink) -> Result<(), Error> {
            unreachable!("fixture has no blobs")
        }
        fn commit(self, _: Manifest) -> Result<Packet, Error> {
            self.0.ok_or(Error::Source)
        }
    }
    let packet = restore(
        archive(&mut source).as_slice(),
        &CODE,
        budget(),
        |doc, entry| doc.module == CONTACTS && contacts::fields(entry).is_ok(),
        |_| Ok(ContactRestore(None)),
    )
    .unwrap();
    let restored = Entry::from_snapshot(&packet, actor(), budget()).unwrap();
    for doc in [&entry, &restored] {
        let view = |show| {
            contacts::view_with_fields("contact", doc, &rules, show, |_| unreachable!()).unwrap()
        };
        assert_eq!(view(false)["hiddenSensitive"], 1);
        assert!(view(false)["fields"].get("email").is_none());
        assert!(view(true).to_string().contains(canary));
        let list = |include| contacts::list_summary(doc, &rules, include).unwrap();
        assert_eq!(
            list(false),
            serde_json::json!({"needsReview":false,"hiddenSensitive":1})
        );
        assert!(list(true)["fields"]["email"].to_string().contains(canary));
        for audience in [TextAudience::Ai, TextAudience::LocalSearch] {
            assert_eq!(
                doc.projected_text(CONTACTS, &rules, audience)
                    .unwrap()
                    .as_deref(),
                Some("Public")
            );
        }
    }
}

fn rejected(bytes: &[u8], code: &[u8; 32]) -> Error {
    let stage = Stage::default();
    let published = stage.published.clone();
    let err = decode(Cursor::new(bytes), code, stage).expect_err("damaged archive was accepted");
    assert!(!published.get(), "a partial restore was published");
    err
}

#[test]
fn wrong_credentials_or_writer_psk_never_publish() {
    let mut source = Source::journal();
    let bytes = archive(&mut source);
    assert!(matches!(rejected(&bytes, &[13; 32]), Error::Authentication));
    let mut keys = writer_keys(&CODE, &CODE_ID).unwrap();
    keys.psk.fill(0);
    let mut forged = Vec::new();
    write_archive(&mut forged, &mut source, &keys).unwrap();
    assert!(matches!(rejected(&forged, &CODE), Error::Authentication));
}

#[test]
fn corruption_reordering_and_truncation_never_publish() {
    let bytes = archive(&mut Source::generated(3 * RECORD_LEN as u64 + 17));
    assert_eq!((bytes.len() - HEADER_LEN) % RECORD_LEN, 0);
    assert!(bytes.len() >= HEADER_LEN + 4 * RECORD_LEN);
    for index in [
        0,
        4,
        8,
        27,
        HEADER_LEN + 10,
        HEADER_LEN + 2 * RECORD_LEN + 9,
        bytes.len() - 1,
    ] {
        let mut corrupt = bytes.clone();
        corrupt[index] ^= 1;
        assert!(matches!(
            rejected(&corrupt, &CODE),
            Error::Format | Error::Authentication
        ));
    }
    let mut swapped = bytes.clone();
    let (prefix, rest) = swapped.split_at_mut(HEADER_LEN + RECORD_LEN);
    prefix[HEADER_LEN..].swap_with_slice(&mut rest[..RECORD_LEN]);
    assert!(matches!(rejected(&swapped, &CODE), Error::Authentication));

    let mut removed = bytes.clone();
    removed.drain(HEADER_LEN + RECORD_LEN..HEADER_LEN + 2 * RECORD_LEN);
    assert!(matches!(rejected(&removed, &CODE), Error::Authentication));
    for end in [
        0,
        HEADER_LEN - 1,
        HEADER_LEN,
        bytes.len() - RECORD_LEN,
        bytes.len() - 1,
    ] {
        assert!(matches!(
            rejected(&bytes[..end], &CODE),
            Error::Format | Error::Authentication
        ));
    }
    let mut extra = bytes;
    extra.push(1);
    assert!(matches!(rejected(&extra, &CODE), Error::Format));
}

#[test]
fn inconsistent_inventory_cannot_be_published() {
    for delta in [-1, 1] {
        let mut source = Source::journal();
        let blob = &mut source.manifest.blobs[0];
        blob.size = blob
            .size
            .map(|size| size.checked_add_signed(delta).unwrap());
        let mut bytes = Vec::new();
        let error = write_archive(
            &mut bytes,
            &mut source,
            &writer_keys(&CODE, &CODE_ID).unwrap(),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Source));
        assert!(matches!(rejected(&bytes, &CODE), Error::Format));
    }

    let mut duplicate = Source::journal();
    duplicate
        .manifest
        .documents
        .push(duplicate.manifest.documents[0].clone());
    let error = write_archive(
        io::sink(),
        &mut duplicate,
        &writer_keys(&CODE, &CODE_ID).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(error, Error::Format));
}

// The child inherits no accumulated high-water mark from the other Rust tests.
// Limit locked memory explicitly and measure actual RSS too: RLIMIT_MEMLOCK
// alone would not catch an implementation buffering the entire blob on its heap.
#[test]
fn large_blob_streams_with_limited_memlock() {
    use std::{fs, os::unix::net::UnixStream, process::Command, thread};
    const CHILD: &str = "PRIVATALE_TEST_BACKUP_STREAM_CHILD";
    const SIZE: u64 = 24 * 1024 * 1024;
    if std::env::var_os(CHILD).is_none() {
        let result = Command::new("prlimit")
            .arg("--memlock=1048576:1048576")
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "large_blob_streams_with_limited_memlock"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return;
    }
    let limits = fs::read_to_string("/proc/self/limits").unwrap();
    let limits = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max locked memory"))
        .unwrap();
    assert_eq!(
        limits.split_whitespace().take(2).collect::<Vec<_>>(),
        ["1048576", "1048576"]
    );
    fn peak_kib() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap()
    }
    struct CountingStage(u64);
    impl BackupStage for CountingStage {
        type Output = u64;
        fn document(&mut self, _: &Document, data: &mut dyn Read) -> Result<(), Error> {
            io::copy(data, &mut io::sink()).map_err(Error::Io)?;
            Ok(())
        }
        fn blob(&mut self, _: &Blob, data: &mut dyn Read) -> Result<(), Error> {
            self.0 += io::copy(data, &mut io::sink()).map_err(Error::Io)?;
            Ok(())
        }
        fn commit(self, _: Manifest) -> Result<u64, Error> {
            Ok(self.0)
        }
    }
    let mut source = Source::generated(SIZE);
    let keys = writer_keys(&CODE, &CODE_ID).unwrap();
    let (writer, reader) = UnixStream::pair().unwrap();
    let baseline = peak_kib();
    let worker = thread::spawn(move || write_archive(writer, &mut source, &keys).unwrap());
    assert_eq!(decode(reader, &CODE, CountingStage(0)).unwrap(), SIZE);
    worker.join().unwrap();
    let growth_kib = peak_kib().saturating_sub(baseline);
    assert!(
        growth_kib < SIZE / 2048,
        "resident growth {growth_kib} KiB for a {} KiB blob",
        SIZE / 1024
    );
}

// RFC 9180 DeriveKeyPair input for this published synthetic fixture only.
struct VectorCoins;
impl rand_core::TryRng for VectorCoins {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(u32::from_le_bytes([42; 4]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(u64::from_le_bytes([42; 8]))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<(), Self::Error> {
        bytes.fill(42);
        Ok(())
    }
}
impl rand_core::TryCryptoRng for VectorCoins {}

#[test]
fn logical_backup_vector() {
    use privatale_core::documents::Packet;

    fn hex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        (0..value.len())
            .step_by(2)
            .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap())
            .collect()
    }

    let mut rows = include_str!("../../../test-vectors/backup-v1.csv").lines();
    assert_eq!(
        rows.next().unwrap(),
        "code_hex,archive_hex,owner_hex,created_at,modules,document_module,document_id_hex,epoch,snapshot_hex,blob_document,blob_id_hex,blob_hex"
    );
    let [
        code,
        archive,
        owner,
        created_at,
        modules,
        doc_module,
        doc_id,
        epoch,
        snapshot,
        blob_doc,
        blob_id,
        ciphertext,
    ]: [&str; 12] = rows
        .next()
        .unwrap()
        .split(',')
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert!(rows.next().is_none());

    let code: [u8; 32] = hex(code).try_into().unwrap();
    let mut archive = hex(archive);
    let (manifest, snapshots, blobs) = decode(archive.as_slice(), &code, Stage::default()).unwrap();
    let modules: Vec<String> = modules.split('|').map(String::from).collect();
    assert_eq!(modules, ["contacts", "journal"]);
    let snapshot = hex(snapshot);
    let ciphertext = hex(ciphertext);
    let doc = Document {
        module: modules[doc_module.parse::<usize>().unwrap()].clone(),
        id: hex(doc_id).try_into().unwrap(),
        epoch: epoch.parse().unwrap(),
        size: snapshot.len() as u64,
    };
    let docs = vec![doc];
    let parent = &docs[blob_doc.parse::<usize>().unwrap()];
    let expected_blob = Blob {
        module: parent.module.clone(),
        doc_id: parent.id,
        id: hex(blob_id).try_into().unwrap(),
        size: Some(ciphertext.len() as u64),
    };
    assert_eq!(
        manifest,
        Manifest {
            owner: hex(owner).try_into().unwrap(),
            created_at: created_at.parse().unwrap(),
            modules,
            documents: docs,
            blobs: vec![expected_blob],
        }
    );
    let mut source = Source {
        manifest: manifest.clone(),
        snapshots: vec![snapshot],
        ciphertext,
        generated_blob: None,
    };
    assert_eq!(snapshots, source.snapshots);
    assert_eq!(blobs.as_slice(), std::slice::from_ref(&source.ciphertext));

    let code_id = [2; 16];
    let keys = writer_keys(&code, &code_id).unwrap();
    let mut reproduced = Vec::new();
    encode(
        &mut reproduced,
        &mut source,
        &code_id,
        &keys,
        &mut VectorCoins,
    )
    .unwrap();
    assert!(
        reproduced == archive,
        "writer disagrees with the backup vector"
    );

    // Verify that the stored bodies are an actual snapshot and its encrypted attachment.
    let document = &manifest.documents[0];
    let packet = Packet {
        doc_id: document.id,
        epoch: document.epoch,
        bytes: snapshots.into_iter().next().unwrap(),
    };
    let entry = Entry::from_snapshot(&packet, actor(), budget()).unwrap();
    assert_eq!(entry.markdown(), "a synthetic journal");
    let attachments = entry.attachments().unwrap();
    assert_eq!(attachments.len(), 1);
    let attachment = attachments.values().next().unwrap();
    assert_eq!(attachment.blob_id, manifest.blobs[0].id);
    let context = blob_v1::Context::Media {
        owner_id: manifest.owner,
        doc_id: document.id,
        blob_id: attachment.blob_id,
        format_version: 1,
    };
    let (header, record) = blobs[0].split_at(45);
    let mut reader = blob_v1::Reader::new(context, attachment.file_key.as_bytes(), header).unwrap();
    let content = reader.authenticated_prefix(record).unwrap();
    reader.finish().unwrap();
    assert_eq!(content.as_slice(), b"synthetic attachment");
    assert_eq!(content.len() as u64, attachment.size);

    // Flip the same first ciphertext byte as the independent Python recipient.
    archive[HEADER_LEN + 1] ^= 1;
    assert!(matches!(rejected(&archive, &code), Error::Authentication));
}

#[test]
fn verify_authenticates_outer_frames_and_semantically_checks_the_inventory() {
    use privatale_core::backup_v1::verify;
    fn check(source: &mut Source) -> Result<Manifest, Error> {
        verify(archive(source).as_slice(), &CODE, budget(), |_, _| true)
    }
    let mut source = Source::journal();
    assert_eq!(check(&mut source).unwrap(), source.manifest);
    let bytes = archive(&mut source);
    assert!(matches!(
        verify(bytes.as_slice(), &[0; 32], budget(), |_, _| true),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        verify(bytes.as_slice(), &CODE, budget(), |_, _| false),
        Err(Error::InvalidDocument(DOC_ID))
    ));
    let mut damaged = bytes;
    *damaged.last_mut().unwrap() ^= 1;
    assert!(matches!(
        verify(damaged.as_slice(), &CODE, budget(), |_, _| true),
        Err(Error::Authentication)
    ));

    source.snapshots[0][0] ^= 1;
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidDocument(DOC_ID))
    ));
    source.snapshots[0][0] ^= 1;
    source.manifest.documents[0].epoch += 1;
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidDocument(DOC_ID))
    ));

    let mut source = Source::journal();
    *source.ciphertext.last_mut().unwrap() ^= 1;
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidBlob(BLOB_ID))
    ));
    *source.ciphertext.last_mut().unwrap() ^= 1;
    source.manifest.owner = [2; 16];
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidBlob(BLOB_ID))
    ));

    // The outer AEAD and inner AEAD are both valid; plaintext is one byte
    // shorter than the snapshot declares, but has the same padded wire size.
    let mut source = Source::journal();
    let context = blob_v1::Context::Media {
        owner_id: OWNER,
        doc_id: DOC_ID,
        blob_id: BLOB_ID,
        format_version: 1,
    };
    let body = b"synthetic attachmen";
    let mut encoder = blob_v1::Encoder::new(context, &[11; 32], body.len() as u64).unwrap();
    source.ciphertext = encoder.header().to_vec();
    source.ciphertext.extend(encoder.next(body).unwrap());
    encoder.finish().unwrap();
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidBlob(BLOB_ID))
    ));

    // A valid omission is explicit; absence from the table or an extra
    // manifest-only omission is an inconsistency in the authenticated archive.
    source.manifest.blobs[0].size = None;
    assert_eq!(check(&mut source).unwrap(), source.manifest);
    source.manifest.blobs.clear();
    assert!(matches!(
        check(&mut source),
        Err(Error::InvalidBlob(BLOB_ID))
    ));
    let mut source = Source::journal();
    let orphan = [99; 16];
    source.manifest.blobs.push(Blob {
        module: "journal".into(),
        doc_id: DOC_ID,
        id: orphan,
        size: None,
    });
    assert!(matches!(check(&mut source), Err(Error::InvalidBlob(id)) if id == orphan));
}

#[test]
fn verify_accepts_shared_attachment_bytes_only_with_consistent_metadata() {
    fn with_alias(size: u64, key: [u8; 32]) -> Source {
        let mut source = Source::journal();
        let packet = privatale_core::documents::Packet {
            doc_id: DOC_ID,
            epoch: EPOCH,
            bytes: source.snapshots.pop().unwrap(),
        };
        let mut entry = Entry::from_snapshot(&packet, actor(), budget()).unwrap();
        entry
            .add_attachment(&AttachmentSpec {
                id: [9; 16],
                blob_id: BLOB_ID,
                mime: "text/plain".into(),
                size,
                created_at: 102,
                caption: String::new(),
                file_key: FileKey::new(key),
            })
            .unwrap();
        let snapshot = entry.snapshot().unwrap().bytes;
        source.manifest.documents[0].size = snapshot.len() as u64;
        source.snapshots.push(snapshot);
        source
    }
    let size = b"synthetic attachment".len() as u64;
    for (alias_size, key, valid) in [
        (size, [11; 32], true),
        (size + 1, [11; 32], false),
        (size, [12; 32], false),
    ] {
        let wire = archive(&mut with_alias(alias_size, key));
        let result =
            privatale_core::backup_v1::verify(wire.as_slice(), &CODE, budget(), |_, _| true);
        if valid {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::InvalidBlob(BLOB_ID))));
        }
    }
}

#[test]
fn verify_distinguishes_inner_and_outer_damage_in_a_later_record() {
    use privatale_core::backup_v1::verify;
    let mut source = Source::journal_with_media(&vec![42; 3 * blob_v1::CHUNK]);
    let mut bytes = archive(&mut source);
    assert_eq!(
        verify(bytes.as_slice(), &CODE, budget(), |_, _| true).unwrap(),
        source.manifest
    );
    // Damage the second physical record, after the manifest and document.
    bytes[HEADER_LEN + 2 * RECORD_LEN - 1] ^= 1;
    assert!(matches!(
        verify(bytes.as_slice(), &CODE, budget(), |_, _| true),
        Err(Error::Authentication)
    ));
    // Re-seal a damaged final inner record with an authentic outer stream.
    *source.ciphertext.last_mut().unwrap() ^= 1;
    assert!(matches!(
        verify(archive(&mut source).as_slice(), &CODE, budget(), |_, _| {
            true
        }),
        Err(Error::InvalidBlob(BLOB_ID))
    ));
}

#[test]
fn semantic_restore_commits_only_after_authentication_and_preserves_omissions() {
    struct Restore<'a> {
        published: &'a Cell<bool>,
        documents: usize,
        ciphertext: Option<Vec<u8>>,
    }

    impl RestoreStage for Restore<'_> {
        type Output = (Manifest, Option<Vec<u8>>);
        type BlobWriter = Vec<u8>;

        fn document(&mut self, doc: &Document, entry: &Entry) -> Result<(), Error> {
            assert_eq!(doc.id, DOC_ID);
            assert_eq!(entry.epoch(), EPOCH);
            assert_eq!(entry.markdown(), "a synthetic journal");
            assert_eq!(entry.attachments().unwrap().len(), 1);
            self.documents += 1;
            Ok(())
        }

        fn open_blob(&mut self, blob: &Blob) -> Result<Vec<u8>, Error> {
            assert_eq!(blob.id, BLOB_ID);
            Ok(Vec::new())
        }

        fn finish_blob(&mut self, _: &Blob, writer: Vec<u8>) -> Result<(), Error> {
            assert!(self.ciphertext.replace(writer).is_none());
            Ok(())
        }

        fn commit(self, manifest: Manifest) -> Result<Self::Output, Error> {
            assert_eq!(self.documents, 1);
            self.published.set(true);
            Ok((manifest, self.ciphertext))
        }
    }

    let published = Cell::new(false);
    let process = |bytes: &[u8]| {
        published.set(false);
        restore(
            bytes,
            &CODE,
            budget(),
            |_, _| true,
            |manifest| {
                assert_eq!(manifest.owner, OWNER);
                Ok(Restore {
                    published: &published,
                    documents: 0,
                    ciphertext: None,
                })
            },
        )
    };

    let mut source = Source::journal_with_media(&vec![42; 3 * blob_v1::CHUNK]);
    let mut bytes = archive(&mut source);
    let (manifest, ciphertext) = process(&bytes).unwrap();
    assert_eq!(manifest, source.manifest);
    assert_eq!(ciphertext.as_deref(), Some(source.ciphertext.as_slice()));
    assert!(published.get());

    *bytes.last_mut().unwrap() ^= 1;
    assert!(matches!(process(&bytes), Err(Error::Authentication)));
    assert!(!published.get());

    *source.ciphertext.last_mut().unwrap() ^= 1;
    assert!(matches!(
        process(&archive(&mut source)),
        Err(Error::InvalidBlob(BLOB_ID))
    ));
    assert!(!published.get());

    source.manifest.blobs[0].size = None;
    let (manifest, ciphertext) = process(&archive(&mut source)).unwrap();
    assert_eq!(manifest, source.manifest);
    assert!(ciphertext.is_none());
    assert!(published.get());
}
