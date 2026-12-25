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
//! Measure retained allocations of the real index in a standalone process.
//! The drop delta counts requested bytes, excluding allocator overhead.
use privatale_core::documents::{
    Budget, Entry, Replica,
    query::Query,
    search::{Index, Row},
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

struct Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOC: Meter = Meter;
// SAFETY: allocation and deallocation use the same system allocator and layout.
// The accounting performs no allocations and never changes the returned pointer.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplies the GlobalAlloc layout.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            LIVE.fetch_add(layout.size(), Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: forward the original pointer and layout unchanged.
        unsafe { System.dealloc(ptr, layout) }
    }
}

fn main() {
    let replica = Replica {
        device_id: [8; 16],
        peer_id: 777,
    };
    let budget = Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    };
    let text = "София Café 東京 snow—moon 2048 Αθήνα İstanbul हिन्दी Straße. ".repeat(10);
    for count in [10_000u128, 50_000] {
        let mut index = Index::default();
        let mut nanos = 0;
        for i in 1..=count {
            let id = i.to_be_bytes();
            let entry = Entry::create(
                id,
                1,
                replica,
                budget,
                1,
                "2031-07-20",
                &format!("ScaleToken{i} {text}"),
            )
            .unwrap();
            let start = Instant::now();
            index.set(id, Row::project(&entry).unwrap());
            nanos += start.elapsed().as_nanos();
        }
        for (term, expected) in [
            ("scaletoken1", 1),
            ("scaletoken*", count),
            ("\"София Café\"", count),
        ] {
            let query = Query::parse(term).unwrap();
            for run in 0..3 {
                let start = Instant::now();
                let ids = index
                    .query(&query, None, |_| panic!("unexpected document load"))
                    .unwrap();
                let us = start.elapsed().as_micros();
                assert_eq!(ids.len() as u128, expected.min(100));
                println!(
                    "{}",
                    serde_json::json!({"entries":count,"query":term,"run":run,"us":us})
                );
            }
        }
        let before = LIVE.load(Relaxed);
        drop(index);
        let retained = before - LIVE.load(Relaxed);
        println!(
            "{}",
            serde_json::json!({"entries":count,"buildMs":nanos/1_000_000,"nativeIndexBytes":retained})
        );
    }
}
