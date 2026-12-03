CREATE TABLE pending_tag_names(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE) WITHOUT ROWID;
PRAGMA main.user_version=6;
PRAGMA mailbox.user_version=6;
