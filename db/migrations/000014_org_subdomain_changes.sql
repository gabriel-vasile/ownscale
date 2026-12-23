-- Counts renames of the organization's subdomain, which are capped as each
-- new name may need a new TLS certificate.
-- +goose Up
ALTER TABLE organizations ADD COLUMN subdomain_changes INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE organizations DROP COLUMN subdomain_changes;
