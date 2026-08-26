-- +goose Up
ALTER TABLE folders ADD COLUMN owner_user_id VARCHAR(36) NULL;
ALTER TABLE items ADD COLUMN owner_user_id VARCHAR(36) NULL;
CREATE INDEX IF NOT EXISTS idx_folders_owner_user ON folders(owner_user_id);
CREATE INDEX IF NOT EXISTS idx_items_owner_user ON items(owner_user_id);

-- +goose Down
DROP INDEX IF EXISTS idx_items_owner_user;
DROP INDEX IF EXISTS idx_folders_owner_user;
