package sqlite

import (
	"database/sql"

	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/store"
)

type Store = sqlstore.Store

func Open(path string) (*Store, error) {
	return sqlstore.Open(path)
}

func OpenWithDB(db *sql.DB, dialect string) (*Store, error) {
	return sqlstore.OpenWithDB(db, dialect)
}

var _ store.Store = (*Store)(nil)
