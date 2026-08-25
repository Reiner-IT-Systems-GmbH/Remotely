-- +goose Up
ALTER TABLE items MODIFY type VARCHAR(32) NOT NULL;

-- +goose Down
ALTER TABLE items MODIFY type VARCHAR(8) NOT NULL;
