package sqlite

import (
	"database/sql"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// Open opens an encrypted-at-rest cache database.
// SQLCipher integration is stubbed; production uses CGO SQLCipher build tag.
type Cache struct {
	DB *sql.DB
}

func Open(path, passphrase string) (*Cache, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// TODO: PRAGMA key when SQLCipher linked
	dsn := path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, err
	}
	_ = passphrase
	return &Cache{DB: db}, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS sync_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cached_items (
  id TEXT PRIMARY KEY, payload TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS item_outbox (
  id TEXT PRIMARY KEY, item_id TEXT NOT NULL, operation TEXT NOT NULL,
  payload TEXT NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_outbox (
  id TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at TEXT NOT NULL
);
`)
	return err
}

func (c *Cache) Close() error { return c.DB.Close() }

func (c *Cache) LastSync() (string, error) {
	var v string
	err := c.DB.QueryRow(`SELECT value FROM sync_meta WHERE key='last_sync'`).Scan(&v)
	return v, err
}

func (c *Cache) SetLastSync(ts string) error {
	_, err := c.DB.Exec(`INSERT OR REPLACE INTO sync_meta (key,value) VALUES ('last_sync',?)`, ts)
	return err
}
