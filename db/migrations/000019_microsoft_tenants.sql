-- +goose Up
-- The Microsoft tenant that the user's last login proves, '' if none.
ALTER TABLE users ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
-- A rule with a tenant lets in its people at any domain, and match_value only
-- names it.
ALTER TABLE org_join_rules ADD COLUMN tenant_id TEXT NOT NULL DEFAULT '';
CREATE UNIQUE INDEX org_join_rules_tenant_id_idx ON org_join_rules (provider, tenant_id) WHERE tenant_id != '';

-- +goose Down
DROP INDEX org_join_rules_tenant_id_idx;
ALTER TABLE org_join_rules DROP COLUMN tenant_id;
ALTER TABLE users DROP COLUMN tenant_id;
