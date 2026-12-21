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
// Deterministic SYNTHETIC cases, never an entropy source for production IDs.
use loro::{ExportMode, LoroDoc};
use privatale_core::{documents::*, markdown::Markdown};
fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}
fn actor(n: u8) -> Replica {
    Replica {
        device_id: [n; 16],
        peer_id: n as u64,
    }
}
fn fork(e: &Entry, n: u8) -> Entry {
    Entry::from_snapshot(&e.snapshot().unwrap(), actor(n), budget()).unwrap()
}
fn seed() -> Entry {
    Entry::create(
        [1; 16],
        1,
        actor(1),
        budget(),
        123,
        "2026-11-12",
        "🦀SECRET e\u{301} **x**\r\n",
    )
    .unwrap()
}
fn deep(e: &Entry) -> loro::LoroValue {
    let d = LoroDoc::new();
    d.import(&e.snapshot().unwrap().bytes).unwrap();
    d.get_deep_value()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn future_kept(e: &Entry) -> bool {
    let d = LoroDoc::new();
    d.import(&e.snapshot().unwrap().bytes).unwrap();
    d.get_map("futureSchema")
        .get("kept")
        .is_some_and(|v| v.get_deep_value() == loro::LoroValue::Bool(true))
}
fn projection(e: &Entry) -> String {
    let attachment = e.attachment([7; 16]).unwrap().map(|a| {
        // Verify the SYNTHETIC key without ever putting key bytes in the report.
        assert!(a.file_key.as_bytes() == &[9; 32]);
        assert_eq!(a.blob_id, [8; 16]);
        assert_eq!(a.mime, "image/png");
        assert_eq!(a.size, 42);
        assert_eq!(a.created_at, 123);
        format!(
            "{}:{}:{}",
            hex(a.caption.as_bytes()),
            a.deleted,
            hex(&a.blob_id)
        )
    });
    format!(
        "{}|{}|{:?}|{:?}|{}|{:?}|{}|{}|{:?}",
        hex(e.markdown().as_bytes()),
        e.entry_date().unwrap(),
        e.tags().unwrap(),
        e.privacy().unwrap(),
        e.is_deleted().unwrap(),
        e.modified_at().unwrap(),
        Markdown::new(&e.markdown()).nodes().len(),
        future_kept(e),
        attachment
    )
}
fn spec() -> AttachmentSpec {
    AttachmentSpec {
        id: [7; 16],
        blob_id: [8; 16],
        mime: "image/png".into(),
        size: 42,
        created_at: 123,
        caption: "caption".into(),
        file_key: FileKey::new([9; 32]),
    }
}
pub fn cases(first: u64, count: u64) -> Vec<u8> {
    let orders = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    let mut output = String::new();
    for seed_id in first..first + count {
        for order in orders {
            let mut initial = seed();
            initial.add_attachment(&spec()).unwrap();
            let p = initial.snapshot().unwrap();
            let raw = LoroDoc::new();
            raw.import(&p.bytes).unwrap();
            raw.set_peer_id(55).unwrap();
            raw.get_map("futureSchema").insert("kept", true).unwrap();
            let p = Packet {
                bytes: raw.export(ExportMode::Snapshot).unwrap(),
                ..p
            };
            initial = Entry::from_snapshot(&p, actor(1), budget()).unwrap();
            let mut replicas = [fork(&initial, 1), fork(&initial, 2), fork(&initial, 3)];
            let mut x = seed_id + 1;
            for (i, e) in replicas
                .iter_mut()
                .take(if seed_id % 2 == 0 { 2 } else { 3 })
                .enumerate()
            {
                for step in 0..5u64 {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                    let action = (x >> 32) % 8;
                    let now = if i == 0 { 9_000_000_000_000 } else { seed_id };
                    e.edit_at(now, |e| match action {
                        0 => e.splice(
                            (x % (e.markdown().chars().count() as u64 + 1)) as usize,
                            0,
                            if i == 0 {
                                "**A🦀"
                            } else if i == 1 {
                                "*B e\u{301}"
                            } else {
                                "C\r\n"
                            },
                        ),
                        1 => {
                            e.set_tag(if step % 2 == 0 { "same" } else { "different" }, x % 2 == 0)
                        }
                        2 => e.set_entry_date(if i == 0 { "2026-11-10" } else { "2026-11-11" }),
                        3 => e.mark_deleted(100),
                        4 => e.restore(),
                        5 => e.set_attachment_caption([7; 16], if i == 0 { "A" } else { "B" }),
                        6 => e.remove_attachment([7; 16], 100),
                        _ => e.set_privacy(PrivacyFlag::EncryptedOnly, x % 2 == 0),
                    })
                    .unwrap();
                }
            }
            let packets: Vec<_> = replicas.iter().map(|e| e.snapshot().unwrap()).collect();
            for replica in &mut replicas {
                for _ in 0..2 {
                    for i in order {
                        replica.apply(&packets[i]).unwrap();
                    }
                }
            }
            assert_eq!(deep(&replicas[0]), deep(&replicas[1]));
            assert_eq!(deep(&replicas[0]), deep(&replicas[2]));
            let choice = if seed_id % 2 == 0 {
                ReviewChoice::KeepDeleted
            } else {
                ReviewChoice::Restore
            };
            if let Some(n) = replicas[0].review().unwrap() {
                replicas[0].resolve_review(&n.token, choice).unwrap();
            }
            if let Some(n) = replicas[0].attachment_review([7; 16]).unwrap() {
                replicas[0].resolve_review(&n.token, choice).unwrap();
            }
            let packet = replicas[0].snapshot().unwrap();
            replicas[1].apply(&packet).unwrap();
            replicas[2].apply(&packet).unwrap();
            assert_eq!(deep(&replicas[0]), deep(&replicas[1]));
            assert_eq!(deep(&replicas[0]), deep(&replicas[2]));
            // Every epoch run keeps only proven local additions. Old base is acknowledged
            // before the GC; no metadata differences are guessed away.
            let mut a = fork(&replicas[0], 1);
            if a.is_deleted().unwrap() {
                a.restore().unwrap();
            }
            let mut b = fork(&a, 2);
            let base = b.recovery_base();
            b.splice(0, 0, "LOCAL").unwrap();
            a.splice(0, 0, "REMOTE").unwrap();
            let packet = a.forget_history().unwrap();
            match b
                .recover_epoch(
                    &packet,
                    Some(&base),
                    CopyIdentity {
                        id: [20; 16],
                        source_revision: 7,
                        created_at: 999,
                    },
                )
                .unwrap()
            {
                EpochRecovery::ConflictCopy { copy, notice } => {
                    assert_eq!(copy.markdown(), "LOCAL");
                    assert!(!format!("{notice:?}").contains("SECRET"));
                    assert_eq!(
                        copy.privacy().unwrap().encrypted_only,
                        a.privacy().unwrap().encrypted_only
                    );
                }
                _ => panic!("expected delta copy"),
            }
            assert_eq!(deep(&a), deep(&b));
            assert!(future_kept(&a) && future_kept(&b));
            assert!(a.attachment([7; 16]).unwrap().is_some());
            output.push_str(&projection(&a));
            output.push('\n');
        }
    }
    output.into_bytes()
}

fn pack(packets: &[Packet]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in packets {
        out.extend_from_slice(&p.doc_id);
        out.extend_from_slice(&p.epoch.to_be_bytes());
        out.extend_from_slice(&(p.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&p.bytes);
    }
    out
}
fn unpack(mut input: &[u8]) -> Vec<Packet> {
    let mut out = Vec::new();
    while !input.is_empty() {
        assert!(input.len() >= 28);
        let id = input[..16].try_into().unwrap();
        let epoch = u64::from_be_bytes(input[16..24].try_into().unwrap());
        let n = u32::from_be_bytes(input[24..28].try_into().unwrap()) as usize;
        input = &input[28..];
        assert!(n <= 1_000_000 && n <= input.len());
        out.push(Packet {
            doc_id: id,
            epoch,
            bytes: input[..n].to_vec(),
        });
        input = &input[n..];
    }
    out
}
pub fn execute(input: &[u8]) -> Vec<u8> {
    match input.first().copied().unwrap_or(0) {
        0 => cases(0, 8),
        1 => {
            let mut e = seed();
            let initial = e.snapshot().unwrap();
            let v = e.version();
            e.edit_at(42, |e| e.splice(0, 0, "native🦀")).unwrap();
            let delta = e.changes_since(&v).unwrap();
            let shallow = e.forget_history().unwrap();
            pack(&[initial, delta, shallow])
        }
        2 => {
            let p = unpack(&input[1..]);
            assert_eq!(p.len(), 3);
            let mut e = Entry::from_snapshot(&p[0], actor(3), budget()).unwrap();
            e.apply(&p[1]).unwrap();
            let base = e.recovery_base();
            assert!(matches!(
                e.recover_epoch(
                    &p[2],
                    Some(&base),
                    CopyIdentity {
                        id: [21; 16],
                        source_revision: 7,
                        created_at: 9
                    }
                )
                .unwrap(),
                EpochRecovery::Installed
            ));
            e.edit_at(1, |e| e.splice(e.markdown().chars().count(), 0, " wasm💡"))
                .unwrap();
            pack(&[e.snapshot().unwrap()])
        }
        3 => {
            let p = unpack(&input[1..]);
            assert_eq!(p.len(), 1);
            let e = Entry::from_snapshot(&p[0], actor(4), budget()).unwrap();
            projection(&e).into_bytes()
        }
        4 => check_empty_backup(&input[1..]),
        5 => privatale_core::format_v1::open(&[3; 32], &[1; 16], 2, &input[1..])
            .map(|floor| floor.to_le_bytes().to_vec())
            .unwrap_or_default(),
        6 => {
            let password = std::str::from_utf8(&input[1..]).unwrap();
            privatale_core::operations::account::password_policy(password)
                .err()
                .unwrap_or("ok")
                .as_bytes()
                .to_vec()
        }
        7 => {
            use privatale_core::operations::account::{format_code, parse_code};
            let text = std::str::from_utf8(&input[1..]).unwrap();
            match parse_code(text) {
                Ok(code) => format_code(&code).as_bytes().to_vec(),
                Err(error) => error.as_bytes().to_vec(),
            }
        }
        8 => {
            use privatale_core::{recovery_v1, sync_item_v1::Error};
            let mut entropy = Some(&input[1..]);
            let frame = recovery_v1::seal_profile_amk_with_entropy(
                &[1; 32],
                [2; 16],
                [3; 16],
                &[4; 32],
                &mut |dest| {
                    let supplied = entropy.take().ok_or(Error::EntropyUnavailable)?;
                    if supplied.len() != dest.len() {
                        return Err(Error::EntropyUnavailable);
                    }
                    dest.copy_from_slice(supplied);
                    Ok(())
                },
            );
            match frame {
                Err(Error::EntropyUnavailable) => b"E_ENTROPY".to_vec(),
                Ok(bytes) => {
                    let key =
                        recovery_v1::open_profile_amk(&[1; 32], [2; 16], [3; 16], &bytes).unwrap();
                    assert_eq!(*key, [4; 32]);
                    b"ok".to_vec()
                }
                Err(e) => panic!("unexpected profile sealing error: {e:?}"),
            }
        }
        _ => panic!("invalid synthetic test operation"),
    }
}

/// Decodes a synthetic Python-generated archive using the real portable API.
fn check_empty_backup(bytes: &[u8]) -> Vec<u8> {
    use privatale_core::backup_v1::{BackupStage, Blob, Document, Error, Manifest, decode};
    struct Empty;
    impl BackupStage for Empty {
        type Output = Vec<u8>;
        fn document(&mut self, _: &Document, _: &mut dyn std::io::Read) -> Result<(), Error> {
            Err(Error::Format)
        }
        fn blob(&mut self, _: &Blob, _: &mut dyn std::io::Read) -> Result<(), Error> {
            Err(Error::Format)
        }
        fn commit(self, manifest: Manifest) -> Result<Vec<u8>, Error> {
            if manifest.created_at != 123 || !manifest.modules.is_empty() {
                return Err(Error::Format);
            }
            Ok(manifest.owner.to_vec())
        }
    }
    decode(bytes, &[1; 32], Empty).unwrap_or_default()
}
