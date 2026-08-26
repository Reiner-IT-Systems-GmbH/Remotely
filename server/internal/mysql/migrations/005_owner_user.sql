-- +goose Up
ALTER TABLE folders ADD COLUMN owner_user_id VARCHAR(36) NULL;
ALTER TABLE items ADD COLUMN owner_user_id VARCHAR(36) NULL;
CREATE INDEX idx_folders_owner_user ON folders(owner_user_id);
CREATE INDEX idx_items_owner_user ON items(owner_user_id);

-- +goose Down
DROP INDEX idx_items_owner_user ON items;
DROP INDEX idx_folders_owner_user ON folders;
ALTER TABLE items DROP COLUMN owner_user_id;
ALTER TABLE folders DROP COLUMN owner_user_id;
