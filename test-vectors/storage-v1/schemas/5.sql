ALTER TABLE journal_dates ADD COLUMN parent BLOB CHECK(parent IS NULL OR length(parent)=16);
ALTER TABLE journal_dates ADD COLUMN trashed INTEGER NOT NULL DEFAULT 0;
CREATE INDEX journal_children ON journal_dates(parent,start,end,created,id);
PRAGMA main.user_version=5;
PRAGMA mailbox.user_version=5;
