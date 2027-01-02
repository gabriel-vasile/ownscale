-- +goose Up
-- An organization's files are in the directory named after its ID. This fails
-- if an organization's are still elsewhere: v0.1.22 moves them when it starts.
CREATE TABLE data_dir_check (
    same INTEGER CONSTRAINT start_v0_1_22_first_to_move_data CHECK (same)
);
INSERT INTO data_dir_check SELECT data_dir = id FROM organizations;
DROP TABLE data_dir_check;
DROP INDEX idx_organizations_data_dir;
ALTER TABLE organizations DROP COLUMN data_dir;

-- +goose Down
ALTER TABLE organizations ADD COLUMN data_dir TEXT NOT NULL DEFAULT '';
UPDATE organizations SET data_dir = id;
CREATE UNIQUE INDEX idx_organizations_data_dir ON organizations(data_dir);
