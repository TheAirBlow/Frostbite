-- +goose Up
-- hidden inbounds are omitted from subscriptions directly, while remaining usable as internal targets (e.g. for Turnable)
ALTER TABLE inbounds ADD COLUMN hidden BOOLEAN NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE inbounds DROP COLUMN hidden;
