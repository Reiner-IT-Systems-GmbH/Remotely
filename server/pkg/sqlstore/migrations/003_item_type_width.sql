-- +goose Up
-- SQLite ignores VARCHAR length; keep a marker so versions stay aligned with MySQL.
SELECT 1;

-- +goose Down
SELECT 1;
