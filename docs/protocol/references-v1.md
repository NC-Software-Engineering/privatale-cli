# Document references v1

An address identifies a document within the current owner. Its ID is the same
across a new epoch, key rotation, migration, backup/restore and account linking.
A copy has its own ID.

| Context | Canonical spelling | Target |
| --- | --- | --- |
| Document or field | `module/docId` or `module/docId#field` | Document, optionally one field |
| Tag register | `tag/docId` | Document in the `tags` stream |
| Link register | `link/module/docId` | Whole document |
| Journal parent register value | `journal/docId` | Whole journal entry |
| Internal Markdown destination | `privatale:module/docId` | Whole document |
| Attachment destination | `attachment:attachmentId` | Attachment in the containing document |

Module names are case-sensitive labels from the core stream registry, including
`journal` for the main stream. A document ID is a nonzero 16-byte identifier
encoded as exactly 32 lowercase hexadecimal digits, in byte order. A field is
case-sensitive UTF-8. It may have slash-separated components, such as
`meta/priority`. Each component must be nonempty and exclude whitespace, control
characters and `#`. Parsing performs no trimming, case folding or percent decoding.
The grammar identifies a field independently of whether that field exists.

Register namespaces other than `tag/` and `link/` are opaque to this parser.
Inside the reserved `link/` namespace an unregistered module is invalid. A new
module that writes links must register its label and gate the new account format
before publication so older clients can detect the compatibility boundary.

Journal and finance store ranked `tag/<id>` registers in the CRDT map
`tagReferences`. Layout 6 migrates legacy names from the original registers
map and preserves their ranks and removal flags. This also distinguishes a
legacy name spelled as 32 hexadecimal digits from a reference. Catalogue
names collapse whitespace and preserve case. Names outside the catalogue
grammar remain in the legacy map. The contacts stream keeps its own rules.

An interrupted conversion resumes from the local database. The catalogue
document is committed before the referencing record. Late legacy changes are
normalized after receipt. Finance emits rules version 2 and reads versions
1 and 2. Account format 4 covers the new representation. CLI tag filters
resolve catalogue aliases, including `search --query` with `tag:<name>`.

Internal Markdown destinations and reference registers
address whole documents. A suffix such as `#title`, `#^block` or a trailing
`#` is invalid in these contexts. The attachment scheme keeps its document-local
meaning and its existing handler.

The journal stores its parent in the LWW register named `parent`. An absent
register in an older entry and an empty winning value both mean root. Moving
an entry to the root writes an empty value. A concurrent cycle suppresses the
edge from the smallest document ID in the cycle for display only.

## Resolving a target locally

Use the store for the addressed owner and module. A live document is `active`,
a document in the trash is `trashed`, a durable purge marker means `purged`,
and a document absent locally without a marker is `unknown`. An unavailable or
released module also gives `unknown`. Storage errors are reported separately.

References contain identity only. Deleting, restoring, purging or forgetting
the history of a target leaves referencing documents byte-for-byte unchanged.
No title or body is copied from the target into a reference. Restoring from the
trash returns the same ID to `active`; forgetting history preserves that ID.

## Links in Markdown

The Markdown parser recognizes a valid `privatale:<module>/<docId>` link
destination, including destinations supplied by reference definitions. Core
lists each target once in first-appearance order. Code spans, code blocks and
image descriptions do not create document references.

Interactive journal `show` escapes terminal control characters and adds the
local state for each linked document. Piped output returns the stored Markdown.
For Markdown interchange, the caller supplies a one-to-one table of documents
and relative paths for the source file. Export and import translate matching
destinations in opposite directions and preserve unlisted destinations.

Contacts rules version 2 writes membership in the ranked boolean register
`link/contacts/<docId>`. The reader accepts rules version 1 for the same
stream. Contacts layout 7 converts old `tag/contact-<docId>` operations with
their original clock, actor and boolean value. It preserves queued edits and
converts late old-client operations after receipt. While conversion is pending,
the contact view compares both spellings by their original rank. This migration
is scoped to the contacts stream. Account format 5 covers contact links.
