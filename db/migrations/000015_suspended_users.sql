-- +goose Up
-- Suspended users can't use the console or sign in, and their devices are
-- paused.
ALTER TABLE users ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE users DROP COLUMN suspended;
