-- +goose Up
ALTER TABLE users DROP COLUMN upstream_groups;
DELETE FROM orgconfigs WHERE path IN ('oidc_restrictions', 'oidc_restrictions_notes');

-- +goose Down
ALTER TABLE users ADD COLUMN upstream_groups TEXT NOT NULL DEFAULT '[]';
