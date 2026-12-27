-- +goose Up
-- An admin and the company directory suspend users independently, so that
-- neither undoes the other. suspended is whether either did.
ALTER TABLE users RENAME COLUMN suspended TO suspended_by_admin;
ALTER TABLE users ADD COLUMN suspended_by_directory INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN suspended INTEGER NOT NULL AS (suspended_by_admin OR suspended_by_directory) VIRTUAL;

-- directory_connections are organizations whose company directory reports who
-- works there.
CREATE TABLE directory_connections (
    organization_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    -- The login provider whose users the directory lists.
    provider TEXT NOT NULL,
    -- SHA-256 of the token the directory sends.
    token_hash TEXT NOT NULL DEFAULT '',
    last_sync_at DATETIME,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX idx_directory_connections_token ON directory_connections(token_hash) WHERE token_hash != '';

-- directory_users are the people a directory reported, whether or not they
-- have an account here.
CREATE TABLE directory_users (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES directory_connections(organization_id) ON DELETE CASCADE,
    -- Matches users.provider_user_id. Empty if the directory didn't send one.
    directory_id TEXT NOT NULL,
    user_name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    given_name TEXT NOT NULL DEFAULT '',
    family_name TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL,
    -- Deleted people are kept, as inactive, so that they can't join again.
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX idx_directory_users_directory_id ON directory_users(organization_id, directory_id) WHERE directory_id != '';
CREATE UNIQUE INDEX idx_directory_users_user_name ON directory_users(organization_id, user_name COLLATE NOCASE) WHERE deleted = 0;

-- +goose Down
DROP TABLE directory_users;
DROP TABLE directory_connections;
ALTER TABLE users DROP COLUMN suspended;
ALTER TABLE users DROP COLUMN suspended_by_directory;
ALTER TABLE users RENAME COLUMN suspended_by_admin TO suspended;
