-- Additive tables created on demand by the named module, sync or diagnostic operation.
CREATE TABLE module_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1), stream BLOB NOT NULL);
CREATE TABLE sync_disabled(id INTEGER PRIMARY KEY CHECK(id=1));
CREATE TABLE sync_retry(label TEXT PRIMARY KEY, attempts INTEGER NOT NULL, due INTEGER);
CREATE TABLE module_rebuild(id INTEGER PRIMARY KEY CHECK(id=1), mac BLOB NOT NULL);
CREATE TABLE module_receipts(
  stream BLOB PRIMARY KEY, cursor BLOB NOT NULL, pushed BLOB NOT NULL,
  mac BLOB NOT NULL, recorded_ms BLOB NOT NULL, manifest BLOB, device BLOB NOT NULL,
  files_hash BLOB NOT NULL, pair BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE mailbox.module_release(
  id INTEGER PRIMARY KEY CHECK(id=1), cursor BLOB NOT NULL, pushed BLOB NOT NULL, mac BLOB NOT NULL
);
CREATE TABLE diagnostic_run(id INTEGER PRIMARY KEY CHECK(id=1), report TEXT NOT NULL);
