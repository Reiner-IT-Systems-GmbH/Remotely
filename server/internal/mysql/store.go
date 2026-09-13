package mysql

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"os"
	"time"

	_ "github.com/go-sql-driver/mysql"
	"github.com/pressly/goose/v3"

	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/models"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

type Store struct {
	inner *sqlstore.Store
}

func OpenFromEnv() (*Store, error) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		host := getenv("DB_HOST", "127.0.0.1")
		port := getenv("DB_PORT", "3306")
		user := getenv("DB_USER", "remotely")
		pass := getenv("DB_PASSWORD", "remotely")
		dbName := getenv("DB_NAME", "remotely")
		dsn = fmt.Sprintf("%s:%s@tcp(%s:%s)/%s?parseTime=true&multiStatements=true", user, pass, host, port, dbName)
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(25)
	goose.SetBaseFS(embedMigrations)
	if err := goose.SetDialect("mysql"); err != nil {
		return nil, err
	}
	if err := goose.Up(db, "migrations"); err != nil {
		return nil, err
	}
	inner, err := sqlstore.OpenWithDB(db, "mysql")
	if err != nil {
		return nil, err
	}
	return &Store{inner: inner}, nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (s *Store) Close() error                                       { return s.inner.Close() }
func (s *Store) Migrate(ctx context.Context) error                  { return s.inner.Migrate(ctx) }
func (s *Store) EnsureDevAdmin(ctx context.Context) (*models.User, error) {
	return s.inner.EnsureDevAdmin(ctx)
}
func (s *Store) EnsureAdmin(ctx context.Context, email, password, displayName string) (*models.User, error) {
	return s.inner.EnsureAdmin(ctx, email, password, displayName)
}
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	return s.inner.GetUserByEmail(ctx, email)
}
func (s *Store) GetUserByID(ctx context.Context, id string) (*models.User, error) {
	return s.inner.GetUserByID(ctx, id)
}
func (s *Store) CreateUser(ctx context.Context, u *models.User) error { return s.inner.CreateUser(ctx, u) }
func (s *Store) UpsertUser(ctx context.Context, u *models.User) error  { return s.inner.UpsertUser(ctx, u) }
func (s *Store) UpdateUserTOTP(ctx context.Context, userID, secret string, enabled bool) error {
	return s.inner.UpdateUserTOTP(ctx, userID, secret, enabled)
}
func (s *Store) ListOrganizations(ctx context.Context) ([]models.Organization, error) {
	return s.inner.ListOrganizations(ctx)
}
func (s *Store) GetOrganization(ctx context.Context, id string) (*models.Organization, error) {
	return s.inner.GetOrganization(ctx, id)
}
func (s *Store) CreateOrganization(ctx context.Context, org *models.Organization) error {
	return s.inner.CreateOrganization(ctx, org)
}
func (s *Store) ReplaceOrganization(ctx context.Context, org *models.Organization) error {
	return s.inner.ReplaceOrganization(ctx, org)
}
func (s *Store) ListGroups(ctx context.Context, orgID string) ([]models.Group, error) {
	return s.inner.ListGroups(ctx, orgID)
}
func (s *Store) CreateGroup(ctx context.Context, g *models.Group) error { return s.inner.CreateGroup(ctx, g) }
func (s *Store) ReplaceGroup(ctx context.Context, g *models.Group) error {
	return s.inner.ReplaceGroup(ctx, g)
}
func (s *Store) AddGroupMember(ctx context.Context, groupID, userID string) error {
	return s.inner.AddGroupMember(ctx, groupID, userID)
}
func (s *Store) ListUserGroupIDs(ctx context.Context, userID, orgID string) ([]string, error) {
	return s.inner.ListUserGroupIDs(ctx, userID, orgID)
}
func (s *Store) ListFolders(ctx context.Context, orgID string) ([]models.Folder, error) {
	return s.inner.ListFolders(ctx, orgID)
}
func (s *Store) ListPrivateFolders(ctx context.Context, orgID, userID string) ([]models.Folder, error) {
	return s.inner.ListPrivateFolders(ctx, orgID, userID)
}
func (s *Store) EnsurePrivateRoot(ctx context.Context, orgID, userID string) (*models.Folder, error) {
	return s.inner.EnsurePrivateRoot(ctx, orgID, userID)
}
func (s *Store) GetFolder(ctx context.Context, id string) (*models.Folder, error) {
	return s.inner.GetFolder(ctx, id)
}
func (s *Store) CreateFolder(ctx context.Context, f *models.Folder) error { return s.inner.CreateFolder(ctx, f) }
func (s *Store) UpdateFolder(ctx context.Context, f *models.Folder) error { return s.inner.UpdateFolder(ctx, f) }
func (s *Store) ReplaceFolder(ctx context.Context, f *models.Folder) error {
	return s.inner.ReplaceFolder(ctx, f)
}
func (s *Store) DeleteFolder(ctx context.Context, id string) error        { return s.inner.DeleteFolder(ctx, id) }
func (s *Store) DeleteFolderTree(ctx context.Context, id string) error {
	return s.inner.DeleteFolderTree(ctx, id)
}
func (s *Store) GetFolderACL(ctx context.Context, folderID string) ([]models.FolderACL, error) {
	return s.inner.GetFolderACL(ctx, folderID)
}
func (s *Store) SetFolderACL(ctx context.Context, acl models.FolderACL) error {
	return s.inner.SetFolderACL(ctx, acl)
}
func (s *Store) EffectiveRole(ctx context.Context, folderID string, groupIDs []string) (models.Role, error) {
	return s.inner.EffectiveRole(ctx, folderID, groupIDs)
}
func (s *Store) ListItems(ctx context.Context, folderID string) ([]models.Item, error) {
	return s.inner.ListItems(ctx, folderID)
}
func (s *Store) ListItemsByOrg(ctx context.Context, orgID string) ([]models.Item, error) {
	return s.inner.ListItemsByOrg(ctx, orgID)
}
func (s *Store) ListPrivateItemsByUser(ctx context.Context, orgID, userID string) ([]models.Item, error) {
	return s.inner.ListPrivateItemsByUser(ctx, orgID, userID)
}
func (s *Store) GetItem(ctx context.Context, id string) (*models.Item, error) { return s.inner.GetItem(ctx, id) }
func (s *Store) CreateItem(ctx context.Context, item *models.Item) error      { return s.inner.CreateItem(ctx, item) }
func (s *Store) UpdateItem(ctx context.Context, item *models.Item) error      { return s.inner.UpdateItem(ctx, item) }
func (s *Store) ReplaceItem(ctx context.Context, item *models.Item) error {
	return s.inner.ReplaceItem(ctx, item)
}
func (s *Store) DeleteItem(ctx context.Context, id string) error                { return s.inner.DeleteItem(ctx, id) }
func (s *Store) ListItemsSince(ctx context.Context, since time.Time) ([]models.Item, error) {
	return s.inner.ListItemsSince(ctx, since)
}
func (s *Store) ListFoldersSince(ctx context.Context, since time.Time) ([]models.Folder, error) {
	return s.inner.ListFoldersSince(ctx, since)
}
func (s *Store) AppendAudit(ctx context.Context, event *models.AuditEvent) error {
	return s.inner.AppendAudit(ctx, event)
}
func (s *Store) ListAudit(ctx context.Context, limit, offset int) ([]models.AuditEvent, error) {
	return s.inner.ListAudit(ctx, limit, offset)
}
func (s *Store) LastAuditHash(ctx context.Context) (string, error) { return s.inner.LastAuditHash(ctx) }
func (s *Store) EnqueueItemOutbox(ctx context.Context, entry *models.ItemOutboxEntry) error {
	return s.inner.EnqueueItemOutbox(ctx, entry)
}
func (s *Store) FlushItemOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error {
	return s.inner.FlushItemOutbox(ctx, entries)
}
func (s *Store) ListItemOutbox(ctx context.Context) ([]models.ItemOutboxEntry, error) {
	return s.inner.ListItemOutbox(ctx)
}
func (s *Store) ClearItemOutbox(ctx context.Context, ids []string) error {
	return s.inner.ClearItemOutbox(ctx, ids)
}
func (s *Store) GetUserVault(ctx context.Context, userID string) (*models.VaultSnapshot, error) {
	return s.inner.GetUserVault(ctx, userID)
}
func (s *Store) PutUserVault(ctx context.Context, snap *models.VaultSnapshot) error {
	return s.inner.PutUserVault(ctx, snap)
}
