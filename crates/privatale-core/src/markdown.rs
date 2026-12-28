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
//! Byte-preserving source plus an inert CommonMark/GFM event AST.
//! There is deliberately no HTML serializer, URL opener, network or image loader.
//! Consumers must build native elements/text nodes, never concatenate into HTML.
use crate::references::Document;
use pulldown_cmark::{Alignment, CodeBlockKind, Event, Options, Parser, Tag, TagEnd};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LinkTarget {
    /// A typed address inside the current owner.
    Internal(Document),
    /// This target MUST be confirmed by the user before an embedding UI opens it.
    ConfirmationRequired(String),
    /// Unsafe/unsupported destinations are not handed to the UI as URLs.
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Column {
    None,
    Left,
    Center,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Element {
    Paragraph,
    Heading(u8),
    Quote,
    CodeBlock(String),
    List(Option<u64>),
    Item,
    Table(Vec<Column>),
    TableHead,
    TableRow,
    TableCell,
    Emphasis,
    Strong,
    Strikethrough,
    Link(LinkTarget),
    /// Alt children only. No destination exists in this AST, so parsing cannot
    /// authorize fetching external images (including tracking pixels/data URLs).
    ImageAlt,
    Plain,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Node {
    Open(Element),
    Close,
    /// Includes literal raw HTML. It is TEXT, not trusted/sanitized HTML markup.
    Text(String),
    Code(String),
    SoftBreak,
    HardBreak,
    Rule,
    Checkbox(bool),
}

/// Flat arena with child indexes keeps serialization bounded in stack depth.
/// Leaves use the same safe text/link policy as the event stream.
#[derive(Debug, serde::Serialize)]
pub struct Tree {
    pub roots: Vec<usize>,
    pub nodes: Vec<TreeNode>,
}
#[derive(Debug, serde::Serialize)]
pub struct TreeNode {
    pub node: Node,
    pub children: Vec<usize>,
}

pub struct Markdown<'a> {
    source: &'a str,
}
impl<'a> Markdown<'a> {
    pub fn new(source: &'a str) -> Self {
        Self { source }
    }
    /// The only persistence representation: identical UTF-8, including CRLF,
    /// trailing spaces, front-matter-looking text and unpaired Markdown markers.
    pub fn source(&self) -> &'a str {
        self.source
    }
    pub fn tree(&self) -> Tree {
        let mut tree = Tree {
            roots: vec![],
            nodes: vec![],
        };
        let mut stack: Vec<usize> = vec![];
        for node in self.iter_nodes() {
            if node == Node::Close {
                stack.pop();
                continue;
            }
            let i = tree.nodes.len();
            match stack.last() {
                Some(parent) => tree.nodes[*parent].children.push(i),
                None => tree.roots.push(i),
            }
            if matches!(node, Node::Open(_)) {
                stack.push(i);
            }
            tree.nodes.push(TreeNode {
                node,
                children: vec![],
            });
        }
        tree
    }
    /// The start of the visible text on one line, at most `limit` characters.
    pub fn excerpt(&self, limit: usize) -> String {
        use Element::{Emphasis, ImageAlt, Link, Strikethrough, Strong};
        let mut out = String::new();
        let mut left = limit;
        let mut space = false;
        for node in self.iter_nodes() {
            let text = match &node {
                Node::Text(text) | Node::Code(text) => text.as_str(),
                Node::Close
                | Node::Open(Emphasis | Strong | Strikethrough | Link(_) | ImageAlt) => continue,
                _ => " ",
            };
            for c in text.chars() {
                if c.is_whitespace() || c.is_control() {
                    space = !out.is_empty();
                    continue;
                }
                let needed = 1 + usize::from(space);
                if left < needed {
                    return out;
                }
                if std::mem::take(&mut space) {
                    out.push(' ');
                }
                out.push(c);
                left -= needed;
            }
        }
        out
    }

    pub fn nodes(&self) -> Vec<Node> {
        self.iter_nodes().collect()
    }

    pub(crate) fn iter_nodes(&self) -> impl Iterator<Item = Node> + '_ {
        let mut image_depth = 0usize;
        let options =
            Options::ENABLE_TABLES | Options::ENABLE_TASKLISTS | Options::ENABLE_STRIKETHROUGH;
        Parser::new_ext(self.source, options).filter_map(move |event| {
            Some(match event {
                Event::Start(Tag::HtmlBlock) | Event::End(TagEnd::HtmlBlock) => return None,
                Event::Start(tag) => Node::Open(match tag {
                    Tag::Paragraph => Element::Paragraph,
                    Tag::Heading { level, .. } => Element::Heading(level as u8),
                    Tag::BlockQuote(_) => Element::Quote,
                    Tag::CodeBlock(kind) => Element::CodeBlock(match kind {
                        CodeBlockKind::Indented => String::new(),
                        CodeBlockKind::Fenced(info) => info.into_string(),
                    }),
                    Tag::List(start) => Element::List(start),
                    Tag::Item => Element::Item,
                    Tag::Table(columns) => Element::Table(
                        columns
                            .into_iter()
                            .map(|a| match a {
                                Alignment::None => Column::None,
                                Alignment::Left => Column::Left,
                                Alignment::Center => Column::Center,
                                Alignment::Right => Column::Right,
                            })
                            .collect(),
                    ),
                    Tag::TableHead => Element::TableHead,
                    Tag::TableRow => Element::TableRow,
                    Tag::TableCell => Element::TableCell,
                    Tag::Emphasis => Element::Emphasis,
                    Tag::Strong => Element::Strong,
                    Tag::Strikethrough => Element::Strikethrough,
                    Tag::Link { dest_url, .. } => match link_target(&dest_url) {
                        LinkTarget::Internal(_) if image_depth > 0 => Element::Plain,
                        target => Element::Link(target),
                    },
                    Tag::Image { .. } => {
                        image_depth += 1;
                        Element::ImageAlt
                    }
                    // Other extensions are not enabled. Fail inertly if the parser
                    // gains a structural tag; do not turn it into executable markup.
                    _ => Element::Plain,
                }),
                Event::End(TagEnd::Image) => {
                    image_depth -= 1;
                    Node::Close
                }
                Event::End(_) => Node::Close,
                Event::Text(text)
                | Event::Html(text)
                | Event::InlineHtml(text)
                | Event::InlineMath(text)
                | Event::DisplayMath(text)
                | Event::FootnoteReference(text) => Node::Text(text.into_string()),
                Event::Code(text) => Node::Code(text.into_string()),
                Event::SoftBreak => Node::SoftBreak,
                Event::HardBreak => Node::HardBreak,
                Event::Rule => Node::Rule,
                Event::TaskListMarker(checked) => Node::Checkbox(checked),
            })
        })
    }
}

fn link_target(url: &str) -> LinkTarget {
    if let Ok(Some(doc)) = Document::parse_markdown(url) {
        return LinkTarget::Internal(doc);
    }
    let lower = url.to_ascii_lowercase();
    let control_escape = lower.as_bytes().windows(3).any(|w| {
        w[0] == b'%'
            && std::str::from_utf8(&w[1..])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .is_some_and(|b| b <= 0x20 || b == 0x7f)
    });
    let allowed = if lower.starts_with("https://") {
        let host = url[8..].split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty()
    } else {
        lower.starts_with("mailto:") && url.len() > 7
    };
    if !allowed
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        || control_escape
    {
        LinkTarget::Blocked
    } else {
        LinkTarget::ConfirmationRequired(url.to_owned())
    }
}

#[test]
fn arena_replays_the_safe_event_stream() {
    fn flatten(tree: &Tree, ids: &[usize], out: &mut Vec<Node>) {
        for &id in ids {
            let n = &tree.nodes[id];
            out.push(n.node.clone());
            flatten(tree, &n.children, out);
            if matches!(n.node, Node::Open(_)) {
                out.push(Node::Close)
            }
        }
    }
    let source = r#"# Heading

> *em* **strong** ~~strike~~ `code`
> next\
> hard

1. [x] task
2. [ ] open

---

| A | B | C | D |
| :-- | :-: | --: | -- |
| 1 | 2 | 3 | 4 |

~~~rust
fn example(){}
~~~

[doc](privatale:journal/0123456789abcdef0123456789abcdef) [web](https://example.org)
![alt](https://tracker.invalid) [bad](javascript:blocked) <b>text</b>"#;
    let md = Markdown::new(source);
    let tree = md.tree();
    let mut flat = vec![];
    flatten(&tree, &tree.roots, &mut flat);
    assert_eq!(flat, md.nodes());
    assert!(
        flat.iter()
            .any(|e| matches!(e, Node::Open(Element::Link(LinkTarget::Internal(_)))))
    );
    let text = serde_json::to_string(&tree).unwrap();
    assert!(text.contains("privatale:journal/0123456789abcdef0123456789abcdef"));
    assert!(!text.contains("tracker.invalid") && !text.contains("javascript:"));
}

#[cfg(test)]
mod tests {
    use super::Markdown;

    #[test]
    fn an_excerpt_is_one_bounded_line_of_visible_text() {
        let of = |text: &str, limit| Markdown::new(text).excerpt(limit);
        assert_eq!(of("", 10), "");
        assert_eq!(of("  \n\n---\n", 10), "");
        assert_eq!(
            of("a**b**c\nd\n\n> e\n\n```\nf\n  g\n```\n", 99),
            "abc d e f g"
        );
        assert_eq!(of("| x | y |\n|---|---|\n| 1 | 2 |", 99), "x y 1 2");
        // Characters, not bytes, and no space left at the cut.
        assert_eq!(of("лято море", 4), "лято");
        assert_eq!(of("лято море", 5), "лято");
        assert_eq!(of("лято море", 6), "лято м");
    }
}
