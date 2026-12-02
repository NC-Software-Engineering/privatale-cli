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
#![cfg(feature = "documents")]
use loro::{ExportMode, LoroDoc};
use privatale_core::{
    documents::{Budget, Entry, Error, Packet, Replica, random_id},
    markdown::{Element, LinkTarget, Markdown, Node},
};
#[cfg(target_os = "linux")]
use proptest::prelude::*;

fn budget() -> Budget {
    Budget {
        encoded_bytes: 1_000_000,
        text_bytes: 100_000,
    }
}
fn actor(device: u8, peer: u64) -> Replica {
    Replica {
        device_id: [device; 16],
        peer_id: peer,
    }
}
fn seed(text: &str) -> Entry {
    Entry::create([1; 16], 7, actor(1, 1), budget(), 123, "2026-11-12", text).unwrap()
}
fn fork(entry: &Entry, device: u8, peer: u64) -> Entry {
    Entry::from_snapshot(&entry.snapshot().unwrap(), actor(device, peer), budget()).unwrap()
}
fn raw(packet: &Packet, peer: u64) -> LoroDoc {
    let doc = LoroDoc::new();
    doc.import(&packet.bytes).unwrap();
    doc.set_peer_id(peer).unwrap();
    doc
}
fn packet(doc: &LoroDoc) -> Packet {
    Packet {
        doc_id: [1; 16],
        epoch: 7,
        bytes: doc.export(ExportMode::Snapshot).unwrap(),
    }
}
fn deep(entry: &Entry) -> loro::LoroValue {
    raw(&entry.snapshot().unwrap(), 999).get_deep_value()
}

#[test]
fn journal_period_edits_converge_as_one_register_and_keep_identity() {
    let base = seed("body");
    let v = base.version();
    let mut a = fork(&base, 2, 20);
    let mut b = fork(&base, 3, 30);
    a.set_entry_date("1990/1998-06").unwrap();
    b.set_entry_date("2010-03/2014").unwrap();
    let left = a.changes_since(&v).unwrap();
    let right = b.changes_since(&v).unwrap();
    a.apply(&right).unwrap();
    b.apply(&left).unwrap();
    let result = a.entry_date().unwrap();
    assert!(matches!(result.as_str(), "1990/1998-06" | "2010-03/2014"));
    assert_eq!(b.entry_date().unwrap(), result);
    for value in ["", "2005-06", ""] {
        a.set_entry_date(value).unwrap();
        assert_eq!(a.id(), base.id());
        assert_eq!(a.markdown(), "body");
        assert_eq!(a.created_at(), base.created_at());
        assert_eq!(a.entry_date().unwrap(), value);
    }
}

#[test]
fn unicode_byte_preserving_roundtrip_and_scalar_edit_positions() {
    let source = "---\r\nnot: metadata\r\n---\r\n🦀e\u{301}\0\n**unpaired  \n";
    let mut a = seed(source);
    let mut b = fork(&a, 2, 2);
    assert_eq!(a.markdown().as_bytes(), source.as_bytes());
    let before = a.version();
    a.splice(0, 3, "###").unwrap();
    b.apply(&a.changes_since(&before).unwrap()).unwrap();
    assert_eq!(a.markdown(), b.markdown());
    let mut c = seed("🦀e\u{301} z");
    c.splice(1, 2, "💡").unwrap();
    assert_eq!(c.markdown(), "🦀💡 z");
    let old = c.snapshot().unwrap();
    for (pos, len) in [(99, 0), (0, usize::MAX), (usize::MAX, 2)] {
        assert_eq!(c.splice(pos, len, "x"), Err(Error::InvalidPosition));
        assert_eq!(old.bytes, c.snapshot().unwrap().bytes);
    }
    let reloaded = fork(&a, 3, 3);
    assert_eq!(deep(&a), deep(&reloaded));
    assert_eq!(a.version(), reloaded.version());
}

#[test]
fn conf01_02_character_merge_preserves_markers_without_repair() {
    let base = seed("🦀 plain");
    let mut a = fork(&base, 2, 90);
    let mut b = fork(&base, 3, 20);
    let v = base.version();
    a.splice(0, 0, "**").unwrap();
    b.splice(0, 0, "_").unwrap();
    let x = a.changes_since(&v).unwrap();
    let y = b.changes_since(&v).unwrap();
    a.apply(&y).unwrap();
    b.apply(&x).unwrap();
    a.apply(&y).unwrap();
    b.apply(&x).unwrap();
    assert_eq!(deep(&a), deep(&b));
    assert_eq!(a.markdown().matches('*').count(), 2);
    assert_eq!(a.markdown().matches('_').count(), 1);
    assert_eq!(a.markdown().chars().count(), "🦀 plain".chars().count() + 3);
    assert!(a.markdown().ends_with("🦀 plain"));
}

#[test]
fn conf03_04_full_device_tie_break_and_lamport_not_peer_or_time() {
    let base = seed("same");
    let mut a = fork(&base, 2, 900);
    let mut b = fork(&base, 3, 2); // Larger device ID but LOWER Loro peer ID.
    a.set_entry_date("2026-11-13").unwrap();
    b.set_entry_date("2026-11-14").unwrap();
    a.set_tag("shared", true).unwrap();
    b.set_tag("shared", false).unwrap();
    a.set_tag("only-a", true).unwrap();
    b.set_tag("only-b", true).unwrap();
    let x = a.snapshot().unwrap();
    let y = b.snapshot().unwrap();
    a.apply(&y).unwrap();
    b.apply(&x).unwrap();
    assert_eq!(deep(&a), deep(&b));
    assert_eq!(a.entry_date().unwrap(), "2026-11-14");
    let tags = a.tags().unwrap();
    assert!(!tags["shared"]);
    assert!(tags["only-a"] && tags["only-b"]);
    // A causally later edit on the LOWER device ID must win.
    a.set_entry_date("2026-11-15").unwrap();
    b.apply(&a.snapshot().unwrap()).unwrap();
    assert_eq!(b.entry_date().unwrap(), "2026-11-15");
    assert_eq!(b.created_at(), "123"); // No access to the machine's wall clock.
}

#[test]
fn higher_lamport_wins_even_when_device_and_peer_are_lower() {
    let base = seed("abc");
    let mut a = fork(&base, 2, 2);
    let mut b = fork(&base, 3, 900);
    a.splice(0, 0, "1").unwrap();
    a.splice(0, 0, "2").unwrap();
    a.set_entry_date("2028-02-29").unwrap();
    b.set_entry_date("2026-12-01").unwrap();
    let x = a.snapshot().unwrap();
    a.apply(&b.snapshot().unwrap()).unwrap();
    b.apply(&x).unwrap();
    assert_eq!(a.entry_date().unwrap(), "2028-02-29");
    assert_eq!(deep(&a), deep(&b));
}

#[test]
fn conf07_same_date_is_not_document_identity() {
    let a = seed("first");
    let b = Entry::create(
        [2; 16],
        7,
        actor(2, 2),
        budget(),
        123,
        "2026-11-12",
        "second",
    )
    .unwrap();
    assert_eq!(a.entry_date().unwrap(), b.entry_date().unwrap());
    assert_ne!(a.id(), b.id());
    let mut receiver = fork(&a, 3, 3);
    assert_eq!(
        receiver.apply(&b.snapshot().unwrap()),
        Err(Error::WrongDocument)
    );
    assert_eq!(receiver.markdown(), "first");
}

#[test]
fn conf15_unknown_root_and_identity_fields_survive_old_client_edit() {
    let base = seed("known");
    let extended = raw(&base.snapshot().unwrap(), 77);
    extended
        .get_map("future")
        .ensure_mergeable_map("nested")
        .unwrap()
        .insert("unknownSetting", 42_i64)
        .unwrap();
    extended
        .get_map("identity")
        .insert("futureHeader", "must survive")
        .unwrap();
    let expected = extended.get_map("future").get_deep_value();
    let mut old = Entry::from_snapshot(&packet(&extended), actor(2, 2), budget()).unwrap();
    old.splice(0, 0, "old client ").unwrap();
    let restored = raw(&old.snapshot().unwrap(), 88);
    assert_eq!(restored.get_map("future").get_deep_value(), expected);
    assert_eq!(
        restored
            .get_map("identity")
            .get("futureHeader")
            .unwrap()
            .into_value()
            .unwrap(),
        "must survive".into()
    );
}

#[test]
fn rejected_imports_are_atomic_and_pending_packets_can_be_retried() {
    let mut a = seed("base");
    let initial = a.snapshot().unwrap();
    let mut b = fork(&a, 2, 2);
    let v0 = b.version();
    b.splice(0, 0, "one ").unwrap();
    let first = b.changes_since(&v0).unwrap();
    let v1 = b.version();
    b.splice(0, 0, "two ").unwrap();
    let second = b.changes_since(&v1).unwrap();
    assert_eq!(a.apply(&second), Err(Error::PendingDependencies));
    assert_eq!(a.snapshot().unwrap().bytes, initial.bytes);
    a.apply(&first).unwrap();
    a.apply(&second).unwrap();
    assert_eq!(deep(&a), deep(&b));
    let unchanged = a.snapshot().unwrap();
    let mut bad = unchanged.clone();
    bad.epoch += 1;
    assert_eq!(a.apply(&bad), Err(Error::WrongEpoch));
    bad = unchanged.clone();
    bad.doc_id = [3; 16];
    assert_eq!(a.apply(&bad), Err(Error::WrongDocument));
    bad = unchanged.clone();
    bad.bytes.truncate(12);
    assert!(a.apply(&bad).is_err());
    for (key, value) in [
        ("schema", "2"),
        ("docId", "forged"),
        ("epoch", "0000000000000008"),
        ("createdAt", "456"),
        ("createdBy", "ffffffffffffffffffffffffffffffff"),
    ] {
        let forged = raw(&unchanged, 900);
        forged.get_map("identity").insert(key, value).unwrap();
        assert!(a.apply(&packet(&forged)).is_err());
        assert_eq!(a.snapshot().unwrap().bytes, unchanged.bytes);
    }
    let forged = raw(&unchanged, 901);
    forged
        .get_map("identity")
        .insert("createdAt", "456")
        .unwrap();
    forged
        .get_map("identity")
        .insert("createdBy", "02".repeat(16))
        .unwrap();
    assert_eq!(a.apply(&packet(&forged)), Err(Error::InvalidSchema));
    assert_eq!(a.snapshot().unwrap().bytes, unchanged.bytes);
}

#[test]
fn validation_and_explicit_budgets_fail_without_mutation() {
    let mut a = seed("original");
    let before = a.snapshot().unwrap();
    for date in [
        "2026-02-29",
        "1900-02-29",
        "2026-13-01",
        "2026-01-00",
        "0000-01-01",
        "🦀🦀ab",
    ] {
        assert_eq!(a.set_entry_date(date), Err(Error::InvalidDate));
    }
    assert_eq!(a.snapshot().unwrap().bytes, before.bytes);
    let noncanonical = raw(&before, 88);
    noncanonical
        .get_map("identity")
        .insert("createdAt", "00123")
        .unwrap();
    assert!(matches!(
        Entry::from_snapshot(&packet(&noncanonical), actor(2, 2), budget()),
        Err(Error::InvalidSchema)
    ));
    let small = Budget {
        encoded_bytes: budget().encoded_bytes,
        text_bytes: 8,
    };
    let mut limited = Entry::from_snapshot(&before, actor(2, 2), small).unwrap();
    assert_eq!(limited.splice(0, 0, "x"), Err(Error::TooLarge));
    assert_eq!(limited.snapshot().unwrap().bytes, before.bytes);
    assert!(matches!(
        Entry::from_snapshot(
            &before,
            actor(2, 2),
            Budget {
                encoded_bytes: 1,
                text_bytes: 100
            }
        ),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        Entry::create([0; 16], 1, actor(2, 2), budget(), 0, "2026-01-01", ""),
        Err(Error::InvalidIdentity)
    ));
    assert!(matches!(
        Entry::from_snapshot(&before, actor(2, 0), budget()),
        Err(Error::InvalidIdentity)
    ));
}

#[test]
fn register_history_prevents_clock_regression_and_overflow_fails_closed() {
    let original = seed("clock");
    let raw = raw(&original.snapshot().unwrap(), 77);
    let actor_id = "01".repeat(16);
    raw.get_map("registers")
        .insert(
            &format!("entryDate/000000000000ffff/{actor_id}"),
            "2027-01-01",
        )
        .unwrap();
    let mut restored = Entry::from_snapshot(&packet(&raw), actor(2, 2), budget()).unwrap();
    restored.set_entry_date("2027-01-02").unwrap();
    assert_eq!(restored.entry_date().unwrap(), "2027-01-02");
    raw.get_map("clocks")
        .insert(&actor_id, "ffffffffffffffff")
        .unwrap();
    let mut exhausted = Entry::from_snapshot(&packet(&raw), actor(2, 2), budget()).unwrap();
    let before = exhausted.snapshot().unwrap();
    assert_eq!(exhausted.splice(0, 0, "x"), Err(Error::ClockExhausted));
    assert_eq!(exhausted.snapshot().unwrap().bytes, before.bytes);
}

#[test]
fn merged_text_budget_and_invalid_tag_values_are_atomic() {
    let base = seed("old");
    let mut small = Entry::from_snapshot(
        &base.snapshot().unwrap(),
        actor(2, 2),
        Budget {
            text_bytes: 4,
            ..budget()
        },
    )
    .unwrap();
    let before = small.snapshot().unwrap();
    let mut donor = fork(&base, 3, 3);
    donor.splice(0, 0, &"x".repeat(100)).unwrap();
    assert_eq!(
        small.apply(&donor.snapshot().unwrap()),
        Err(Error::TooLarge)
    );
    let bad = raw(&before, 77);
    bad.get_map("registers")
        .insert(
            &format!("tag/invalid/00000000000000ff/{}", "03".repeat(16)),
            "not-a-bool",
        )
        .unwrap();
    assert_eq!(small.apply(&packet(&bad)), Err(Error::InvalidSchema));
    assert_eq!(small.snapshot().unwrap().bytes, before.bytes);
}

struct Entropy {
    fail: bool,
    zero: bool,
    next: u8,
}
impl rand_core::TryRng for Entropy {
    type Error = std::io::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst[..8].fill(if self.zero { 0 } else { self.next });
        if self.fail {
            return Err(std::io::Error::other("synthetic entropy failure"));
        }
        dst.fill(if self.zero { 0 } else { self.next });
        self.next += 1;
        Ok(())
    }
}
impl rand_core::TryCryptoRng for Entropy {}
#[test]
fn random_ids_do_not_fall_back_on_partial_or_zero_entropy() {
    let mut rng = Entropy {
        fail: true,
        zero: false,
        next: 7,
    };
    assert_eq!(random_id(&mut rng), Err(Error::EntropyUnavailable));
    rng.fail = false;
    rng.zero = true;
    assert_eq!(random_id(&mut rng), Err(Error::EntropyUnavailable));
    rng.zero = false;
    let a = random_id(&mut rng).unwrap();
    let b = random_id(&mut rng).unwrap();
    assert_eq!(a.len(), 16);
    assert_ne!(a, b);
}

#[cfg(target_os = "linux")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn three_replicas_converge_under_duplicate_and_reversed_delivery(
        edits in prop::collection::vec(".{0,20}", 3..4)
    ) {
        let base = seed("🦀e\u{301}"); let v = base.version();
        let mut replicas: Vec<_> = (0..3).map(|i| fork(&base, i + 2, (5 - i) as u64)).collect();
        let mut deltas = Vec::new();
        for (replica, text) in replicas.iter_mut().zip(&edits) {
            replica.splice(1, 1, text).unwrap();
            deltas.push(replica.changes_since(&v).unwrap());
        }
        for (i, replica) in replicas.iter_mut().enumerate() {
            let order: Vec<_> = if i == 0 { (0..3).collect() } else { (0..3).rev().collect() };
            for j in order { replica.apply(&deltas[j]).unwrap(); replica.apply(&deltas[j]).unwrap(); }
        }
        prop_assert_eq!(deep(&replicas[0]), deep(&replicas[1]));
        prop_assert_eq!(deep(&replicas[0]), deep(&replicas[2]));
        prop_assert_eq!(replicas[0].version(), replicas[2].version());
    }
}

#[test]
fn markdown_source_is_never_normalized_and_gfm_is_structured() {
    let text = "# Heading\r\n\r\n| a | b |\r\n| :- | -: |\r\n| 1 | 2 |\r\n\r\n- [x] done  \r\n- [ ] ~~no~~\r\n\r\n**unpaired\t\0\r\n";
    let md = Markdown::new(text);
    let nodes = md.nodes();
    assert_eq!(md.source().as_bytes(), text.as_bytes());
    assert!(
        nodes
            .iter()
            .any(|n| matches!(n, Node::Open(Element::Heading(1))))
    );
    assert!(
        nodes
            .iter()
            .any(|n| matches!(n, Node::Open(Element::Table(_))))
    );
    assert!(nodes.contains(&Node::Checkbox(true)) && nodes.contains(&Node::Checkbox(false)));
    assert!(nodes.contains(&Node::Open(Element::Strikethrough)));
    let literal_text: String = nodes
        .iter()
        .filter_map(|n| match n {
            Node::Text(t) => Some(t.as_str()),
            _ => None,
        })
        .collect();
    assert!(literal_text.contains("**unpaired"));
    assert_eq!(md.nodes(), nodes);
    assert_eq!(md.source(), text);
}

#[test]
fn markdown_raw_html_is_literal_and_images_have_no_fetch_target() {
    let raw = "<script>alert('synthetic')</script>\n\ninline <img src=x onerror=bad>\n\n![alt](https://tracker.invalid/pixel)\n";
    let md = Markdown::new(raw);
    let nodes = md.nodes();
    assert_eq!(md.source(), raw);
    assert!(
        nodes
            .iter()
            .any(|n| matches!(n, Node::Text(t) if t.contains("<script>")))
    );
    assert!(
        nodes
            .iter()
            .any(|n| matches!(n, Node::Text(t) if t.contains("<img")))
    );
    assert!(nodes.contains(&Node::Open(Element::ImageAlt)));
    assert!(!format!("{nodes:?}").contains("tracker.invalid"));
    // Explicit stack contract for native element builders, no HTML serializer.
    let mut depth = 0;
    for n in nodes {
        match n {
            Node::Open(_) => depth += 1,
            Node::Close => {
                assert!(depth > 0);
                depth -= 1;
            }
            _ => {}
        }
    }
    assert_eq!(depth, 0);
}

#[test]
fn markdown_only_https_and_mailto_are_confirmation_candidates() {
    for url in [
        "https://example.invalid/a",
        "HTTPS://example.invalid",
        "mailto:test@example.invalid",
    ] {
        let text = format!("[label]({url})");
        assert!(
            Markdown::new(&text)
                .nodes()
                .contains(&Node::Open(Element::Link(
                    LinkTarget::ConfirmationRequired(url.to_owned())
                ))),
            "{url}"
        );
    }
    for url in [
        "http://example.invalid",
        "javascript:alert",
        "&#x6a;avascript:alert",
        "data:text/html,x",
        "file:///tmp/x",
        "//example.invalid/x",
        "https:///missing-host",
        "mailto:",
        "https://example.invalid/%0Aevil",
        "mailto:a@b?body=%0dnew",
        "vbscript:evil",
    ] {
        let text = format!("[label]({url})");
        let nodes = Markdown::new(&text).nodes();
        let targets: Vec<_> = nodes
            .iter()
            .filter_map(|n| match n {
                Node::Open(Element::Link(target)) => Some(target),
                _ => None,
            })
            .collect();
        assert_eq!(targets, vec![&LinkTarget::Blocked], "{url}: {nodes:?}");
    }
}

#[test]
fn markdown_internal_targets_follow_the_ast_and_preserve_source() {
    use privatale_core::{documents::links::targets, references::Document};
    let first = Document::new("journal", [1; 16]).unwrap();
    let second = Document::new("journal", [2; 16]).unwrap();
    let hidden = Document::new("journal", [3; 16]).unwrap().markdown();
    let source = format!(
        "[one]({}) and [two][r] and [again]({})\r\n\r\n[r]: {}\r\n\r\n`[code]({hidden})` ![image]({hidden}) ![[alt]({hidden})](img)\n\n```\n[fenced]({hidden})\n```\n",
        first.markdown(),
        first.markdown(),
        second.markdown()
    );
    let entry = seed(&source);
    let ast = Markdown::new(&source);
    assert_eq!(targets(&entry.markdown()), [first, second]);
    assert!(
        ast.nodes()
            .contains(&Node::Open(Element::Link(LinkTarget::Internal(first))))
    );
    assert_eq!(entry.markdown(), source);
    for url in [
        format!("{}#x", first.markdown()),
        format!("privatale:future/{}", "01".repeat(16)),
        "privatale:journal/bad".into(),
        "attachment:example".into(),
    ] {
        let input = format!("[x]({url})");
        assert!(targets(&input).is_empty());
        assert!(
            Markdown::new(&input)
                .nodes()
                .contains(&Node::Open(Element::Link(LinkTarget::Blocked)))
        );
    }
}

#[test]
fn markdown_path_table_is_reversible_and_only_maps_listed_destinations() {
    use privatale_core::{
        documents::links::{LinkPaths, PathError},
        references::Document,
    };
    let a = Document::new("journal", [1; 16]).unwrap();
    let b = Document::new("journal", [2; 16]).unwrap();
    let entries = [
        (a, "../2025/Първи запис.md".to_string()),
        (b, "second.md".to_string()),
    ];
    let paths = LinkPaths::new(entries.clone()).unwrap();
    for (doc, path) in entries {
        let url = doc.markdown();
        assert_eq!(paths.export(&url), path);
        assert_eq!(paths.import(&path), url);
    }
    for value in [
        "missing.md",
        "https://example.invalid",
        "privatale:journal/unknown",
        "privatale:journal/03030303030303030303030303030303",
    ] {
        assert_eq!(paths.export(value), value);
        assert_eq!(paths.import(value), value);
    }
    assert!(matches!(
        LinkPaths::new([(a, "a.md".into()), (a, "b.md".into())]),
        Err(PathError::DuplicateDocument)
    ));
    assert!(matches!(
        LinkPaths::new([(a, "a.md".into()), (b, "a.md".into())]),
        Err(PathError::DuplicatePath)
    ));
    for invalid in [
        "/abs", "//host", "file:x", "a#frag", "a?b", "a\\b", "a\nb", "",
    ] {
        assert!(matches!(
            LinkPaths::new([(a, invalid.into())]),
            Err(PathError::NotRelative)
        ));
    }
}

#[test]
fn independently_migrated_tag_registers_resolve_through_one_alias() {
    use privatale_core::documents::tags::{Catalog, Tag};
    use std::collections::BTreeMap;
    let mut original = seed("source");
    original.set_tag(" Work ", true).unwrap();
    let mut a = fork(&original, 2, 2);
    let mut b = fork(&original, 3, 3);
    let v = original.version();
    for (entry, id) in [(&mut a, [4; 16]), (&mut b, [5; 16])] {
        entry
            .migrate_tag_names(&BTreeMap::from([(" Work ".into(), id)]))
            .unwrap();
    }
    let da = a.changes_since(&v).unwrap();
    let db = b.changes_since(&v).unwrap();
    a.apply(&db).unwrap();
    b.apply(&da).unwrap();
    let catalog = Catalog::new(
        [[4; 16], [5; 16]]
            .into_iter()
            .map(|id| {
                (
                    id,
                    Tag {
                        name: "Work".into(),
                        parent: None,
                        alias_of: None,
                    },
                )
            })
            .collect(),
    )
    .unwrap();
    for entry in [&a, &b] {
        assert!(entry.tags().unwrap().is_empty());
        let refs = entry.tag_references().unwrap();
        assert_eq!(refs.len(), 2);
        for (id, (_, present)) in refs {
            assert!(present);
            assert_eq!(catalog.resolve(id), Some([4; 16]));
        }
    }
}
