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
//! Synthetic, lazy profile. Measure archive working memory separately from storage.
#![cfg(target_arch = "wasm32")]
use privatale_core::{
    backup_v1,
    documents::{Budget, DocumentId as Id, Entry, Replica},
    export_json::writer::{Filters, JournalWriter, Output},
    operations::{
        Key, backup,
        store::{Error, ModuleStore, RecordStore, StoredEntry},
    },
    recovery_v1,
};
use std::io::{self, Write};
struct Profile;
impl RecordStore for Profile {
    fn replica(&self) -> Replica {
        Replica {
            device_id: [2; 16],
            peer_id: 3,
        }
    }
    fn budget(&self) -> Budget {
        Budget {
            encoded_bytes: 1 << 20,
            text_bytes: 65536,
        }
    }
    fn load(&self, id: Id) -> Result<Option<StoredEntry>, Error> {
        let entry = Entry::create(
            id,
            1,
            self.replica(),
            self.budget(),
            1700000000,
            "2026-03-21",
            &"x".repeat(1024),
        )
        .unwrap();
        Ok(Some(StoredEntry { entry, revision: 1 }))
    }
    fn is_retired(&self, _: Id) -> Result<bool, Error> {
        Ok(false)
    }
    fn local_commit(&mut self, _: &Entry, _: Option<u64>, _: Key) -> Result<(), Error> {
        unreachable!()
    }
    fn purge_confirmed(&mut self, _: Id, _: u64, _: Key, _: u64, _: bool) -> Result<(), Error> {
        unreachable!()
    }
}
impl ModuleStore for Profile {
    fn document_page(&self, after: Option<Id>) -> Result<Vec<Id>, Error> {
        let start = u128::from_be_bytes(after.unwrap_or_default()) + 1;
        Ok((start..=10000).take(64).map(u128::to_be_bytes).collect())
    }
}
impl backup::Media for Profile {
    fn open(
        &mut self,
        _: Id,
        _: &privatale_core::record::AttachmentMetadata,
    ) -> Result<Box<dyn io::Read + '_>, backup_v1::Error> {
        unreachable!()
    }
}
struct Count(usize);
impl Write for Count {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[unsafe(no_mangle)]
pub fn measure(archive: bool) -> usize {
    let mut count = Count(0);
    let mut out = io::BufWriter::with_capacity(65536, &mut count);
    if archive {
        let mut view = backup::View {
            owner: [4; 16],
            created_at: 1700000000,
            stores: &[("journal", &Profile)],
            media: Profile,
        };
        let keys = recovery_v1::writer_keys(&[5; 32], &[6; 16]).unwrap();
        backup::encode(&mut out, &mut view, &[6; 16], &keys, &mut |b| {
            b.fill(7);
            Ok(())
        })
        .unwrap();
    } else {
        let filters = Filters::default();
        let mut writer =
            JournalWriter::new(Output::Single(&mut out), false, &filters, None).unwrap();
        for i in 1u128..=10000 {
            let row = Profile.load(i.to_be_bytes()).unwrap().unwrap();
            writer.entry(&row.entry, 1, |_| unreachable!()).unwrap();
        }
        writer.finish(|_, _| unreachable!()).unwrap();
    }
    out.flush().unwrap();
    drop(out);
    count.0
}
