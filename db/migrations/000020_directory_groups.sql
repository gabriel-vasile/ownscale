-- +goose Up
-- What a connected directory's groups end in after the @. It stays the same
-- for as long as the directory is connected, because policies name the groups.
ALTER TABLE directory_connections ADD COLUMN domain TEXT NOT NULL DEFAULT '';
UPDATE directory_connections SET domain = COALESCE((
    SELECT lower(match_value) FROM org_join_rules
    WHERE org_join_rules.organization_id = directory_connections.organization_id
        AND org_join_rules.provider = directory_connections.provider
    ORDER BY created_at, match_value LIMIT 1
), '');

CREATE TABLE directory_groups (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    -- display_name in lower case, which policies use.
    name TEXT NOT NULL,
    display_name TEXT NOT NULL,
    external_id TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (organization_id, name)
);

CREATE TABLE directory_group_members (
    group_id TEXT NOT NULL REFERENCES directory_groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
) WITHOUT ROWID;
CREATE INDEX idx_directory_group_members_user ON directory_group_members(user_id);

-- +goose Down
DROP TABLE directory_group_members;
DROP TABLE directory_groups;
ALTER TABLE directory_connections DROP COLUMN domain;
