-- +goose Up
-- remark given to Turnable apps instead of the host remark; empty falls back to remark
ALTER TABLE hosts ADD COLUMN turnable_remark TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE hosts DROP COLUMN turnable_remark;
