// Package sqlite re-exports the public SQLite store opener (alias for sqlstore).
package sqlite

import (
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/store"
)

// Open returns a store backed by SQLite at path.
func Open(path string) (store.Store, error) {
	return sqlstore.Open(path)
}
