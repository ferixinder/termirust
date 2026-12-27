CREATE TABLE config (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    instance BLOB NOT NULL,
    endpoint BLOB NOT NULL
) STRICT;

CREATE TABLE accounts (
    id BLOB PRIMARY KEY,
    vault BLOB NOT NULL,
    genesis BLOB NOT NULL,
    pin BLOB NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    history INTEGER NOT NULL DEFAULT 0,
    snapshot INTEGER NOT NULL DEFAULT 0,
    journal INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE members (
    account BLOB REFERENCES accounts ON DELETE CASCADE,
    device BLOB,
    bundle BLOB NOT NULL,
    PRIMARY KEY(account, device)
) STRICT;

CREATE TABLE retired (
    account BLOB REFERENCES accounts ON DELETE CASCADE,
    value BLOB,
    PRIMARY KEY(account, value)
) STRICT;

CREATE TABLE objects (
    position INTEGER PRIMARY KEY,
    account BLOB NOT NULL REFERENCES accounts ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    signed_id BLOB NOT NULL,
    pin BLOB NOT NULL,
    author BLOB NOT NULL,
    header BLOB NOT NULL,
    digest BLOB NOT NULL,
    blob BLOB,
    UNIQUE(account, epoch, sequence),
    UNIQUE(account, signed_id)
) STRICT;
CREATE INDEX blobs ON objects(account, digest);
CREATE INDEX pages ON objects(account, position);
CREATE INDEX live ON objects(account) WHERE blob IS NOT NULL;

CREATE TABLE enrollments (
    hash BLOB PRIMARY KEY,
    expires INTEGER NOT NULL,
    account BLOB REFERENCES accounts ON DELETE CASCADE,
    request_hash BLOB
) STRICT;

CREATE TABLE challenges (
    challenge BLOB PRIMARY KEY,
    account BLOB NOT NULL REFERENCES accounts ON DELETE CASCADE,
    device BLOB NOT NULL,
    manifest BLOB NOT NULL,
    expires INTEGER NOT NULL
) STRICT;
CREATE INDEX challenge_expiry ON challenges(expires);

CREATE TABLE sessions (
    hash BLOB PRIMARY KEY,
    account BLOB NOT NULL REFERENCES accounts ON DELETE CASCADE,
    device BLOB NOT NULL,
    manifest BLOB NOT NULL,
    expires INTEGER NOT NULL
) STRICT;
CREATE INDEX session_expiry ON sessions(expires);

CREATE TABLE slots (
    account BLOB REFERENCES accounts ON DELETE CASCADE,
    slot BLOB,
    expires INTEGER NOT NULL,
    owner BLOB,
    commitment BLOB,
    reply BLOB,
    opening BLOB,
    PRIMARY KEY(account, slot)
) STRICT;
CREATE INDEX active_slots ON slots(account, expires) WHERE owner IS NOT NULL;
