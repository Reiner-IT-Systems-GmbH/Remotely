-- +goose Up
CREATE TABLE IF NOT EXISTS user_vault (
    user_id VARCHAR(36) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    protected_key TEXT NOT NULL,
    ciphers TEXT NOT NULL,
    kdf INTEGER NOT NULL DEFAULT 0,
    kdf_iterations INTEGER NOT NULL DEFAULT 0,
    kdf_memory INTEGER NOT NULL DEFAULT 0,
    kdf_parallelism INTEGER NOT NULL DEFAULT 0,
    salt TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- +goose Down
DROP TABLE IF EXISTS user_vault;
