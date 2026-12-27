-- +goose Up
-- company_name is what people are shown for join_key, which is an ID for
-- some providers.
ALTER TABLE users ADD COLUMN company_name TEXT NOT NULL DEFAULT '';
ALTER TABLE org_join_rules ADD COLUMN company_name TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE org_join_rules DROP COLUMN company_name;
ALTER TABLE users DROP COLUMN company_name;
