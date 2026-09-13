package store

import (
	"context"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
)

type Store interface {
	Close() error
	Migrate(ctx context.Context) error

	// Users & Auth
	GetUserByEmail(ctx context.Context, email string) (*models.User, error)
	GetUserByID(ctx context.Context, id string) (*models.User, error)
	CreateUser(ctx context.Context, u *models.User) error
	UpsertUser(ctx context.Context, u *models.User) error
	UpdateUserTOTP(ctx context.Context, userID, secret string, enabled bool) error
	EnsureDevAdmin(ctx context.Context) (*models.User, error)
	EnsureAdmin(ctx context.Context, email, password, displayName string) (*models.User, error)

	// Organizations
	ListOrganizations(ctx context.Context) ([]models.Organization, error)
	GetOrganization(ctx context.Context, id string) (*models.Organization, error)
	CreateOrganization(ctx context.Context, org *models.Organization) error
	ReplaceOrganization(ctx context.Context, org *models.Organization) error

	// Groups
	ListGroups(ctx context.Context, orgID string) ([]models.Group, error)
	CreateGroup(ctx context.Context, g *models.Group) error
	ReplaceGroup(ctx context.Context, g *models.Group) error
	AddGroupMember(ctx context.Context, groupID, userID string) error
	ListUserGroupIDs(ctx context.Context, userID, orgID string) ([]string, error)

	// Folders
	ListFolders(ctx context.Context, orgID string) ([]models.Folder, error)
	ListPrivateFolders(ctx context.Context, orgID, userID string) ([]models.Folder, error)
	EnsurePrivateRoot(ctx context.Context, orgID, userID string) (*models.Folder, error)
	GetFolder(ctx context.Context, id string) (*models.Folder, error)
	CreateFolder(ctx context.Context, f *models.Folder) error
	UpdateFolder(ctx context.Context, f *models.Folder) error
	ReplaceFolder(ctx context.Context, f *models.Folder) error
	DeleteFolder(ctx context.Context, id string) error
	DeleteFolderTree(ctx context.Context, id string) error

	// ACL
	GetFolderACL(ctx context.Context, folderID string) ([]models.FolderACL, error)
	SetFolderACL(ctx context.Context, acl models.FolderACL) error
	EffectiveRole(ctx context.Context, folderID string, groupIDs []string) (models.Role, error)

	// Items
	ListItems(ctx context.Context, folderID string) ([]models.Item, error)
	ListItemsByOrg(ctx context.Context, orgID string) ([]models.Item, error)
	ListPrivateItemsByUser(ctx context.Context, orgID, userID string) ([]models.Item, error)
	GetItem(ctx context.Context, id string) (*models.Item, error)
	CreateItem(ctx context.Context, item *models.Item) error
	UpdateItem(ctx context.Context, item *models.Item) error
	ReplaceItem(ctx context.Context, item *models.Item) error
	DeleteItem(ctx context.Context, id string) error
	ListItemsSince(ctx context.Context, since time.Time) ([]models.Item, error)
	ListFoldersSince(ctx context.Context, since time.Time) ([]models.Folder, error)

	// Audit
	AppendAudit(ctx context.Context, event *models.AuditEvent) error
	ListAudit(ctx context.Context, limit, offset int) ([]models.AuditEvent, error)
	LastAuditHash(ctx context.Context) (string, error)

	// Sync outbox (desktop)
	EnqueueItemOutbox(ctx context.Context, entry *models.ItemOutboxEntry) error
	FlushItemOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error
	ListItemOutbox(ctx context.Context) ([]models.ItemOutboxEntry, error)
	ClearItemOutbox(ctx context.Context, ids []string) error

	GetUserVault(ctx context.Context, userID string) (*models.VaultSnapshot, error)
	PutUserVault(ctx context.Context, snap *models.VaultSnapshot) error
}
