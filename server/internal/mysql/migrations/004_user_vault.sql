-- +goose Up
CREATE TABLE IF NOT EXISTS user_vault (
    user_id VARCHAR(36) PRIMARY KEY,
    email VARCHAR(255) NOT NULL,
    protected_key MEDIUMTEXT NOT NULL,
    ciphers MEDIUMTEXT NOT NULL,
    kdf INT NOT NULL DEFAULT 0,
    kdf_iterations INT NOT NULL DEFAULT 0,
    kdf_memory INT NOT NULL DEFAULT 0,
    kdf_parallelism INT NOT NULL DEFAULT 0,
    salt TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_user_vault_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE IF EXISTS user_vault;
