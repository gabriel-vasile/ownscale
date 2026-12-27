-- +goose Up
-- The GitHub App installation that lists the organization's members. 0 for
-- other directories. connected_as is then the GitHub organization's name.
ALTER TABLE directory_connections ADD COLUMN installation_id INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE directory_connections DROP COLUMN installation_id;
