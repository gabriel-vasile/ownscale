-- +goose Up
-- Encrypted with a key derived from the session secret. Empty for directories
-- that push their changes.
ALTER TABLE directory_connections ADD COLUMN refresh_token TEXT NOT NULL DEFAULT '';
-- The address of the Google admin who gave access.
ALTER TABLE directory_connections ADD COLUMN connected_as TEXT NOT NULL DEFAULT '';
-- Why the last sync failed, for people to read. Empty if it didn't.
ALTER TABLE directory_connections ADD COLUMN last_error TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE directory_connections DROP COLUMN last_error;
ALTER TABLE directory_connections DROP COLUMN connected_as;
ALTER TABLE directory_connections DROP COLUMN refresh_token;
