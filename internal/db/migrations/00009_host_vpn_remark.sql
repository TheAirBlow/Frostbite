-- +goose Up
-- remark given to VPN apps instead of the host remark; empty falls back to remark
ALTER TABLE hosts RENAME COLUMN turnable_remark TO vpn_remark;

-- +goose Down
ALTER TABLE hosts RENAME COLUMN vpn_remark TO turnable_remark;
