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
//! Notifications contain identities only. Publish after the storage commit.
use super::format_id;
use crate::documents::DocumentId;
use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Event {
    DocumentChanged { id: String, stream: String },
    SyncChanged { state: SyncState },
    Locked,
    Unlocked,
}
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SyncState {
    Running,
    Idle,
    Interrupted,
}

#[derive(Default)]
pub struct Events(Vec<Event>);
impl Events {
    pub fn changed(&mut self, id: DocumentId, stream: &str) {
        self.0.push(Event::DocumentChanged {
            id: format_id(&id),
            stream: stream.to_owned(),
        })
    }
    pub fn push(&mut self, event: Event) {
        self.0.push(event)
    }
    pub fn take(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.0)
    }
}

/// A Worker command may apply multiple deliveries to the same document.
/// Keep the first notification and preserve lifecycle events in order.
pub fn for_reply(mut events: Vec<Event>) -> Vec<Event> {
    let mut seen = std::collections::BTreeSet::new();
    events.retain(|event| match event {
        Event::DocumentChanged { id, stream } => seen.insert((stream.clone(), id.clone())),
        _ => true,
    });
    events
}
#[test]
fn one_change_per_stream_and_document_per_reply() {
    let mut events = Events::default();
    events.changed([1; 16], "journal");
    events.changed([1; 16], "journal");
    events.changed([1; 16], "tags");
    events.push(Event::Locked);
    let result = for_reply(events.take());
    assert_eq!(result.len(), 3);
    assert_eq!(result.last(), Some(&Event::Locked));
}
