CREATE TABLE pending_contact_links(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE) WITHOUT ROWID;
PRAGMA main.user_version=7;
PRAGMA mailbox.user_version=7;
