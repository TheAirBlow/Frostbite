-- +goose Up
-- what a squad or a user sees in their subscription instead of the panel wide settings
ALTER TABLE squads ADD COLUMN sub JSONB NOT NULL DEFAULT '{}';
ALTER TABLE users ADD COLUMN sub JSONB NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE squads DROP COLUMN sub;
ALTER TABLE users DROP COLUMN sub;
