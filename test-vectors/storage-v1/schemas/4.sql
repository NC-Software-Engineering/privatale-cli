CREATE TABLE journal_dates(id BLOB PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
    start TEXT NOT NULL,end TEXT NOT NULL,created BLOB NOT NULL) WITHOUT ROWID;
CREATE INDEX journal_date_order ON journal_dates(start,end,created,id);
PRAGMA main.user_version=4;
PRAGMA mailbox.user_version=4;
