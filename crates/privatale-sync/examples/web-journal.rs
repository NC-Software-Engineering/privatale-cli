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
//! Synthetic acceptance entry points for the real core and reference server.
//! Only the WASM fixture links the Node entropy import.
use privatale_core::{
    documents::{DocumentId, Entry, query::Query, search},
    operations::{self, Host, account, events::Event, format_id, journal, store::*, tags},
    ports::EntropySource,
    web_store::{
        MemoryStorage, Storage, WebStore,
        vault::{self, Credential, Session},
    },
};
use privatale_sync::{
    machine::Failure,
    sync_v1::{
        client::{Client, Shared, SyncError},
        server::{MemoryServer, REFERENCE_ORIGIN},
    },
    web,
};
use std::{
    rc::Rc,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;
#[path = "../../privatale-core/examples/support/store_cases.rs"]
mod cases;
use cases::{AMK, DEVICE, LIMIT, OWNER};
const NOW: u64 = 1_767_225_600;
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "./web-port.cjs")]
unsafe extern "C" {
    fn entropy(bytes: *mut u8, len: usize) -> i32;
    fn report(bytes: *const u8, len: usize);
    fn timer(start: i32);
}
#[cfg(target_arch = "wasm32")]
fn fill(bytes: &mut [u8]) -> Result<(), privatale_core::sync_item_v1::Error> {
    // SAFETY: the Web Crypto import writes exactly this live slice before returning.
    if unsafe { entropy(bytes.as_mut_ptr(), bytes.len()) } != 0 {
        return Err(privatale_core::sync_item_v1::Error::EntropyUnavailable);
    }
    Ok(())
}
#[cfg(target_os = "linux")]
use privatale_core::os_fill as fill;
struct Crypto;
impl EntropySource for Crypto {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), privatale_core::sync_item_v1::Error> {
        fill(bytes)
    }
}
impl Host for Crypto {
    fn now_ms(&self) -> operations::Result<u64> {
        Ok(NOW * 1000)
    }
    fn new_id(&self) -> operations::Result<DocumentId> {
        privatale_core::ports::new_id(&mut Crypto).map_err(|_| "E_ENTROPY".into())
    }
}
fn backends(run: impl Fn(&mut dyn cases::ReplicaStore, &mut dyn Inbox, &dyn Outbox)) {
    let mut store = WebStore::open(
        Rc::new(MemoryStorage::default()),
        OWNER,
        DEVICE,
        &AMK,
        LIMIT,
        Box::new(Crypto),
    )
    .unwrap();
    let mut inbox = store.mailbox();
    let outbox = store.mailbox();
    run(&mut store, &mut inbox, &outbox);
}
#[unsafe(no_mangle)]
pub extern "C" fn storage_cases() {
    #[cfg(target_arch = "wasm32")]
    std::panic::set_hook(Box::new(|message| {
        let s = message.to_string();
        // SAFETY: the fixture prints the panic synchronously and never retains the pointer.
        unsafe {
            report(s.as_ptr(), s.len());
        }
    }));
    cases::commit_queue_stale_write_trash_restore_and_purge();
    cases::quarantine_and_checkpoint_advance_only_authenticated_epoch();
    for i in 0..12 {
        let mut order = [0; 4];
        for n in &mut order {
            let mut b = [0; 4];
            fill(&mut b).unwrap();
            *n = u32::from_be_bytes(b);
        }
        cases::replay(vec![i % 4, 2, 1, 1, 3, 3, 0], order)
    }
}

fn client(server: &Shared, device: DocumentId, token: &str) -> Client<Shared> {
    server.0.lock().unwrap().issue_session(OWNER, token);
    Client::new(
        server.clone(),
        Zeroizing::new(token.to_owned()),
        device,
        OWNER,
    )
}
fn locked(session: &mut Session) {
    assert_eq!(
        session.run(|_, _, _| Ok(())).unwrap_err().as_str(),
        "E_LOCKED"
    );
}
fn exercise() {
    let mut code = Zeroizing::new([0; 32]);
    fill(&mut *code).unwrap();
    let mut amk = Zeroizing::new([0; 32]);
    fill(&mut *amk).unwrap();
    let printed = account::format_code(&code);
    let context = account::recovery_context(OWNER, Crypto.new_id().unwrap());
    let registration = account::create(std::iter::empty(), || {
        account::confirm(&printed, Some(&code), &context, &amk, &mut fill)
    })
    .unwrap();
    account::verify_confirmation(&context, &code, &amk, &registration.sealed).unwrap();
    let password = "Worker test synthetic phrase 2026";
    assert!(vault::provision(OWNER, &amk, "short", &code, &mut Crypto).is_err());
    let profile = vault::provision(OWNER, &amk, password, &code, &mut Crypto).unwrap();
    let disk = Rc::new(MemoryStorage::default());
    let mut session = Session::default();
    locked(&mut session);
    let unlock = |s: &mut Session, credential| {
        s.unlock(
            &profile,
            OWNER,
            credential,
            disk.clone(),
            LIMIT,
            Box::new(Crypto),
        )
    };
    unlock(&mut session, Credential::Password(password)).unwrap();
    let server = Shared(Arc::new(Mutex::new(MemoryServer::with_entropy(fill))));
    let device = session
        .run(|store, _, _| Ok(store.replica().device_id))
        .unwrap();
    let tags_disk = Rc::new(MemoryStorage::default());
    let mut a = client(&server, device, "a");
    let id = session
        .run(|s, k, secret| {
            web::publish_root(s, &mut a, context.envelope_id, &registration).unwrap();
            web::register(s, &mut a, secret).unwrap();
            web::publish_root(s, &mut a, context.envelope_id, &registration).unwrap();
            assert_eq!(s.replica().device_id, device);
            let mut draft =
                journal::draft(s, &Crypto, "2031-07-19", "Синьо хвърчило", None).unwrap();
            let cat = s.with_tags(tags_disk.clone(), Box::new(Crypto), |t| {
                tags::set_named(t, &Crypto, k, draft.entry_mut(), "Тайна")?;
                web::sync_module(t, &mut a, secret, NOW).unwrap();
                tags::catalog(t, false)
            })?;
            let id = format_id(&journal::add(s, &Crypto, k, draft).unwrap());
            let child = journal::draft(s, &Crypto, "2031-07-20", "child", Some(&id)).unwrap();
            let child = format_id(&journal::add(s, &Crypto, k, child).unwrap());
            journal::remove(s, &Crypto, k, &child, Some(1)).unwrap();
            let trash = journal::page(
                s,
                &journal::PageRequest::default(),
                journal::List::Trash,
                None,
            )?;
            assert_eq!(trash.items.len(), 1);
            assert_eq!(trash.items[0].id, child);
            journal::trash_restore(s, &Crypto, k, &child, Some(2)).unwrap();
            let results = journal::search(s, "query", "tag:Тайна date:2031 хвър*", || {
                Ok(Some(cat))
            })
            .unwrap();
            assert_eq!(results.ids, std::slice::from_ref(&id));
            assert!(web::sync(s, &mut a, secret, NOW).unwrap().pushed >= 2);
            for bytes in disk.read().unwrap().1.values().chain([&profile]) {
                assert!(!bytes.windows(secret.len()).any(|w| w == secret));
            }
            Ok(id)
        })
        .unwrap();
    let events = session.take_events();
    assert!(matches!(events.first(), Some(Event::Unlocked)));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::DocumentChanged { .. }))
            .count(),
        5
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::SyncChanged { .. }))
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e,Event::DocumentChanged{id:changed,..} if *changed==id))
            .count(),
        1
    );
    session.lock();
    locked(&mut session);
    let image = disk.read().unwrap();
    assert!(matches!(session.take_events().as_slice(), [Event::Locked]));
    let tag_image = tags_disk.read().unwrap();
    for bytes in image
        .1
        .values()
        .chain(tags_disk.read().unwrap().1.values())
        .chain([&profile])
    {
        for value in [
            b"2031-07-19".as_slice(),
            "Синьо".as_bytes(),
            "Тайна".as_bytes(),
            &amk[..],
            &code[..],
            password.as_bytes(),
        ] {
            assert!(!bytes.windows(value.len()).any(|w| w == value));
        }
    }
    assert!(
        unlock(
            &mut session,
            Credential::Password("wrong synthetic password")
        )
        .is_err()
    );
    let wrong = account::format_code(&[55; 32]);
    assert!(unlock(&mut session, Credential::Recovery(&wrong)).is_err());
    assert_eq!(image, disk.read().unwrap());
    assert_eq!(tag_image, tags_disk.read().unwrap());
    locked(&mut session);
    let mut session = Session::default();
    locked(&mut session);
    unlock(&mut session, Credential::Recovery(&printed)).unwrap();
    session
        .run(|s, k, secret| {
            assert_eq!(s.replica().device_id, device);
            assert_eq!(journal::show(s, &id)?.body, "Синьо хвърчило");
            journal::edit(s, &Crypto, k, &id, Some(1), "offline edit")?;
            let mut new = client(&server, device, "new");
            assert!(matches!(
                web::takeover(s, &mut new, secret, REFERENCE_ORIGIN, NOW),
                Err(Failure::Sync(SyncError::DeviceMismatch))
            ));
            server.0.lock().unwrap().revoke_session("a");
            web::takeover(s, &mut new, secret, REFERENCE_ORIGIN, NOW).unwrap();
            web::takeover(s, &mut new, secret, REFERENCE_ORIGIN, NOW).unwrap();
            assert_eq!(web::sync(s, &mut new, secret, NOW).unwrap().pushed, 1);
            assert_eq!(new.devices().unwrap().len(), 1);
            // A wiped profile re-joins with a fresh device and the recovered account key.
            let fresh = Crypto.new_id()?;
            let mut other = client(&server, fresh, "rejoin");
            assert!(web::recover(&mut other, OWNER, &wrong).is_err());
            assert_eq!(new.devices().unwrap().len(), 1);
            let recovered = web::recover(&mut other, OWNER, &printed).unwrap();
            let mut joined = WebStore::open(
                Rc::new(MemoryStorage::default()),
                OWNER,
                fresh,
                &recovered.amk,
                LIMIT,
                Box::new(Crypto),
            )
            .unwrap();
            let mut sk = Zeroizing::new([0; 32]);
            fill(&mut *sk).unwrap();
            web::register(&mut joined, &mut other, &sk).unwrap();
            web::sync(&mut joined, &mut other, &sk, NOW).unwrap();
            let recovered_catalog =
                joined.with_tags(Rc::new(MemoryStorage::default()), Box::new(Crypto), |t| {
                    web::sync_module(t, &mut other, &sk, NOW).unwrap();
                    tags::catalog(t, false)
                })?;
            let found = journal::search(&joined, "query", "tag:Тайна", || {
                Ok(Some(recovered_catalog))
            })?;
            assert_eq!(found.ids, std::slice::from_ref(&id));
            assert_eq!(journal::show(&joined, &id)?.body, "offline edit");
            assert_eq!(journal::list(&joined)?.len(), 2);
            let mut request = journal::PageRequest {
                limit: Some(1),
                ..Default::default()
            };
            let page = journal::page(&joined, &request, journal::List::Journal, None)?;
            assert_eq!(page.items.len(), 1);
            request.cursor = Some(page.next_cursor.unwrap());
            let next = journal::page(&joined, &request, journal::List::Journal, None)?;
            assert_eq!(next.items.len(), 1);
            assert_ne!(page.items[0].id, next.items[0].id);
            let children = journal::page(
                &joined,
                &journal::PageRequest {
                    parent: Some(id.clone()),
                    ..Default::default()
                },
                journal::List::Journal,
                None,
            )?;
            assert_eq!(children.items.len(), 1);
            let rev = journal::show(&joined, &id)?.revision;
            journal::edit(&mut joined, &Crypto, k, &id, Some(rev), "unsent local edit")?;
            let before = journal::show(s, &id)?.revision;
            journal::forget(s, k, &id, Some(before), || Ok(true))?;
            web::sync(s, &mut new, secret, NOW).unwrap();
            web::sync(&mut joined, &mut other, &sk, NOW).unwrap();
            let reviews = journal::reviews(&joined)?;
            assert_eq!(reviews.len(), 1);
            let r = &reviews[0];
            let (review, action) = journal::select_review(
                &joined,
                &id,
                Some(r.revision),
                Some(r.sequence),
                "keep-copy",
            )?;
            let copy = Crypto.new_id()?;
            joined.events().take();
            journal::resolve_review(
                &mut joined,
                review,
                action,
                k,
                NOW,
                |_, _| Ok(copy),
                |_| Ok(()),
            )?;
            assert_eq!(joined.events().take().len(), 2);
            assert_eq!(
                journal::show(&joined, &format_id(&copy))?.body,
                "unsent local edit"
            );
            assert_eq!(journal::show(&joined, &id)?.body, "offline edit");
            assert!(journal::reviews(&joined)?.is_empty());
            web::sync(&mut joined, &mut other, &sk, NOW).unwrap();
            web::sync(s, &mut new, secret, NOW).unwrap();
            assert_eq!(
                journal::show(s, &format_id(&copy))?.body,
                "unsent local edit"
            );
            Ok(())
        })
        .unwrap();
    session.lock();
    locked(&mut session);
}
#[test]
fn web_roundtrip() {
    exercise()
}
#[unsafe(no_mangle)]
pub extern "C" fn session_cases() {
    exercise()
}
#[unsafe(no_mangle)]
pub extern "C" fn search_cost() {
    let mut index = search::Index::default();
    for i in 1..=10_000u128 {
        let source = Entry::create(
            i.to_be_bytes(),
            1,
            cases::REMOTE,
            LIMIT,
            1,
            "2026-01-15",
            &format!("Синьо хвърчило {i}"),
        )
        .unwrap();
        #[cfg(target_arch = "wasm32")]
        // SAFETY: test-only clock signal with no pointers.
        unsafe {
            timer(1)
        }
        index.set(i.to_be_bytes(), search::Row::project(&source).unwrap());
        #[cfg(target_arch = "wasm32")]
        // SAFETY: test-only clock signal with no pointers.
        unsafe {
            timer(0)
        }
    }
    assert_eq!(
        index
            .query(&Query::parse("хвър*").unwrap(), None, |_| unreachable!())
            .unwrap()
            .len(),
        100
    );
}
