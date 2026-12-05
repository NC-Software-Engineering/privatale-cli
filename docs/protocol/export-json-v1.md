# JSON export v1

The journal, manifest and single-file bundle have a numeric `schemaVersion` of 1 and a `kind` of `journal`, `manifest` and `bundle` respectively. JSON is UTF-8. Sort object keys by UTF-8 byte order, use compact separators, literal Unicode, lowercase JSON escapes for control characters and a final LF. Integer fields are unsigned 64-bit values. IDs are nonzero, lowercase, 32-digit hexadecimal strings. References use full IDs and the registered module labels. Directory names and filenames never come from document text.

A directory contains one `<id>.json` per journal record. Each record contains `id`, `createdAt` (Unix seconds), `createdBy` (device ID), `revision` (positive local revision), `markdown`, `deleted`, `needsReview`, `tags`, `internalLinks`, `attachments` and `meta`. Undated records omit `entryDate`; other records use the journal date syntax, including inclusive periods. Optional `parent` and `copyOf` use journal references; a copy also has a positive `copyOfRevision`. Imported records carry the three nonempty origin strings `importedFrom`, `sourceInstance` and `sourceId` together.

Tags carry `ref` (tags reference), `name` (null when the catalog record is unavailable) and a sorted array of alias names. Internal links are unique document references, in Markdown AST encounter order, with a `state` of active, trashed, purged or unknown. Markdown retains the original attachment references. Each currently live attachment has an `id` and optionally a sanitized `fileName`. Attachment keys are never exported. Metadata values have exactly two string members, `type` and `value`, with the types and canonical values in [storage v1](storage-v1.md); an unknown type retains its value. Unknown object members are errors throughout the schema. The `meta` map preserves the complete suffix of each application-defined register key, including slashes and names longer than 64 bytes in historical records. The front-matter key and field-count limits apply when editing front matter.

Write `manifest.json` last. Its `records` array lists the selected IDs in ascending order. Its `files` array lists the exported attachment filenames `<docId>-<attachmentId>.bin` in ascending order. The manifest contains counts `omittedEncryptedOnly` and `omittedSensitive`. A skipped encrypted-only record contributes only to its count. The current journal has no fields marked sensitive.

The single-file form embeds the same manifest, an array `entries` in manifest order, and a `files` object mapping each manifest filename to the lowercase hexadecimal encoding of the decrypted bytes. Both forms use private files (0600) and private output directories (0700). Version, unknown-field, ID and other validation errors use the respective codes `version`, `field`, `id` and `value`. Reject duplicate keys. The decoder accepts ordinary JSON whitespace and member ordering. Encoders and the output oracle require canonical bytes. Check the schema version before choosing a supported kind. A malformed record ID or reference (including a non-string in an ID field) gives `id`; an invalid typed metadata value gives `value`. Calendar validity, interval ordering, the metadata lexical rules, uniqueness and consistency across manifest, records and files are additional semantic constraints on the JSON Schema.

Use `privatale export --json DIR --yes` for a new directory, or `--single-file` with a new filename. Add `--attachments` to include verified decrypted bytes. A missing blob can be fetched for a selected stream with an available account. A failed transfer aborts the export. The journal writer accepts inclusive `--since` and `--until` calendar-day bounds, a tag name and a module label. Select `journal`, `finance`, `contacts` or `tags` with `--module`. Test modules are excluded. The same period and tag filters apply to each record. The omission count refers to the selected records. Complete the directory by writing its manifest after all records and blobs. Readers require the manifest.

Historical name-based tag operations use the catalog and the same conflict resolution as tag filtering. An active historical tag without a corresponding catalog ID cannot be represented as a full reference. In that case the command returns `E_EXPORT_UNRESOLVED_TAG` and leaves the export unpublished. Resolve the name in the catalog before exporting that record.


The Python oracle runs the conformance vectors with the standard library. For external samples using general CommonMark syntax, such as reference definitions or raw HTML, the oracle reads the AST events from the system MD4C library. It verifies the order of unique internal destinations and excludes code, raw HTML and links in image descriptions.

## Module records

An active module has a private subdirectory named for its label. Each file
`<label>/<id>.json` has the numeric `schemaVersion` 1, the module label as
`kind`, a full document `id`, a positive local `revision` and a boolean
`deleted`. Retired documents are excluded. The manifest's `modules` object
maps each selected active module to its ascending document IDs, including
an empty array when no record matched. Its sorted `disabledModules` array
lists selected disabled or released streams. A module which has never been
installed has no manifest entry. Omit empty manifest extensions. The bundle
contains the same records in `entriesByModule`, indexed by module in manifest
order. Journal-only outputs retain their original encoding.

* `contacts` records carry an optional `entryDate`, a `fields` object and
  `links`. Each field (name, email or phone) maps live version IDs to their
  values. A name is required. `needsReview` is true if any field has multiple
  versions. Link keys are full contact references with a target state as in
  the journal.
* `finance` records carry an optional `entryDate`, journal-format `tags` and
  `attachments`, and an immutable `header`. An account header has a currency
  and scale in `unit`; a posting also has nullable financial account references
  `debit` and `credit`. `versions` maps each version ID to its sorted
  `parents` and string `value`. The root version shares the document ID.
  `heads` lists all current tips in ascending order. `agreedVersion` identifies
  the last shared decision and `value` is its value. With multiple tips
  `needsReview` is true. When attachments are requested the manifest and
  bundle file keys use `finance/<docId>-<attachmentId>.bin`.
* `tags` records carry the original `name` and optional tag references
  `parent` and `aliasOf`. An alias retains its own document identity and
  name; `aliasOf` names the canonical tag.


### Sensitive module fields

By default, every exported version of a sensitive field has a JSON null value.
Version IDs, parent IDs, heads and conflict status remain available. Within
one contact field or financial record, all versions share the same visibility.
For finance the agreed `value` follows its version. The manifest counts each
redacted version once in `omittedSensitive`, including historical financial
versions. Supply `--include-sensitive` to export the values. The contact and
finance rules shipped in this version mark all existing fields public.
