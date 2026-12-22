-- A join rule lets anyone whose login proves match_value (e.g. a Google
-- Workspace domain) sign up into organization_id. The primary key keeps a
-- company from being claimed by two organizations.
-- +goose Up
CREATE TABLE org_join_rules (
    provider TEXT NOT NULL,
    match_value TEXT NOT NULL,
    organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (provider, match_value)
);

CREATE INDEX org_join_rules_organization_id_idx ON org_join_rules (organization_id);

-- The join rule value the user's last login proved, '' if none.
ALTER TABLE users ADD COLUMN join_key TEXT NOT NULL DEFAULT '';
-- Users who joined through a join rule wait for a manager's approval.
ALTER TABLE users ADD COLUMN pending_approval INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE users DROP COLUMN pending_approval;
ALTER TABLE users DROP COLUMN join_key;
DROP TABLE IF EXISTS org_join_rules;
