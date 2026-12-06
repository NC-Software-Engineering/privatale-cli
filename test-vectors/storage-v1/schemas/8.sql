CREATE TABLE mcp_grant (
    id TEXT PRIMARY KEY NOT NULL,
    module TEXT NOT NULL,
    tag BLOB CHECK(tag IS NULL OR length(tag) = 16),
    since_day TEXT,
    until_day TEXT,
    expires INTEGER NOT NULL,
    tools INTEGER NOT NULL CHECK(tools BETWEEN 1 AND 15),
    revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
) WITHOUT ROWID;
CREATE TABLE mcp_audit (
    n INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    grant_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    doc BLOB,
    reason TEXT NOT NULL,
    result TEXT NOT NULL
);
CREATE INDEX mcp_audit_grant ON mcp_audit(grant_id,n);
CREATE TABLE mcp_proposal (
    n INTEGER PRIMARY KEY AUTOINCREMENT,
    grant_id TEXT NOT NULL REFERENCES mcp_grant(id),
    tool TEXT NOT NULL,
    doc BLOB NOT NULL CHECK(length(doc) = 16),
    revision BLOB CHECK(revision IS NULL OR length(revision) = 8),
    payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
);
PRAGMA main.user_version=8;
PRAGMA mailbox.user_version=8;
