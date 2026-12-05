# Storage v1 fixtures

Each line in `snapshots/*.hex` is one full Loro snapshot encoded in hexadecimal.
Decode it as bytes before passing it to the document reader. All snapshots have
epoch 1, use a synthetic device, and belong to the following module and ID
(the low byte is shown, all other bytes are zero).

| ID | Module | Fixture |
| --- | --- | --- |
| 01 | journal | Undated parent, all six known metadata types and one opaque type |
| 02 | journal | Imported period entry, copy of 01 at revision 9, child of 01, tagged with 05, Markdown links to 03 and 04 |
| 03 | journal | Trashed, undated target |
| 04 | journal | Purged target represented only by a retirement row |
| 05 | tags | Canonical tag named `work` |
| 06, 07 | contacts | Two named contacts with a directed link from 06 to 07 |
| 08 | finance | EUR account with scale 2 and a versioned name |

Start each database pair with `schemas/1.sql` (the base and sync tables from
revision `0ff32c3`). It expects a keyed main database and a clear attached
database named `mailbox`. The higher numbered files contain cumulative steps:
apply 2 through the chosen journal/finance version, or apply 2 then 7 to
construct the current contacts branch. The integration test supplies synthetic
identities, module binding, snapshot rows and date rows for populated layouts.

The front-matter JSON encodes an ordered mapping as pairs. Scalar nodes carry
a `plain` or `quoted` style, and `seq` contains an array of nodes. Each vector
includes input, logical fields and canonical output. Execute the compatibility
suite offline from the workspace with
`cargo test --locked --offline -p privatale-core --features native-store --test storage_v1`.
