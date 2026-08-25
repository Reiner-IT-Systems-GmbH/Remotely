-- +goose Up
ALTER TABLE folders ADD COLUMN vpn_mode VARCHAR(16) NOT NULL DEFAULT 'inherit';
ALTER TABLE folders ADD COLUMN vpn_item_id VARCHAR(36) NULL;
ALTER TABLE items ADD COLUMN vpn_mode VARCHAR(16) NOT NULL DEFAULT 'inherit';

-- Existing rows with a pinned VPN stay specific (do not silently inherit).
UPDATE items SET vpn_mode = 'specific' WHERE vpn_item_id IS NOT NULL AND vpn_item_id != '';

-- +goose Down
-- SQLite cannot drop columns portably; leave columns in place.
