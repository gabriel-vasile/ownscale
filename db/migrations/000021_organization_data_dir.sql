-- +goose Up
-- The directory in OWNSCALE_DATA_DIR, and in the backups, that holds the
-- organization's files.
ALTER TABLE organizations ADD COLUMN data_dir TEXT NOT NULL DEFAULT '';
UPDATE organizations SET data_dir = subdomain;
CREATE UNIQUE INDEX idx_organizations_data_dir ON organizations(data_dir);

-- +goose Down
-- Versions without the column look for the files in a directory named after the
-- subdomain, so this fails if an organization's are elsewhere.
CREATE TABLE data_dir_check (
    same INTEGER CONSTRAINT data_dir_differs_from_subdomain CHECK (same)
);
INSERT INTO data_dir_check SELECT data_dir = subdomain FROM organizations;
DROP TABLE data_dir_check;
DROP INDEX idx_organizations_data_dir;
ALTER TABLE organizations DROP COLUMN data_dir;
