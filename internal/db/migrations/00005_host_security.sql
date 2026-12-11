-- +goose Up
-- what clients connect with when a proxy in front of the inbound differs from it, empty for the inbound's own
ALTER TABLE hosts ADD COLUMN security TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE hosts DROP COLUMN security;
