package store

import (
	"context"
	"sync"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
)

// Swap lets the desktop client replace the catalog database after connecting
// to a datasource without rebuilding auth/HTTP handlers.
type Swap struct {
	mu    sync.RWMutex
	inner Store
}

func NewSwap(inner Store) *Swap {
	return &Swap{inner: inner}
}

func (s *Swap) Replace(next Store) {
	s.mu.Lock()
	old := s.inner
	s.inner = next
	s.mu.Unlock()
	if old != nil && old != next {
		_ = old.Close()
	}
}

func (s *Swap) current() Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.inner
}

func (s *Swap) Close() error {
	return s.current().Close()
}
func (s *Swap) Migrate(ctx context.Context) error { return s.current().Migrate(ctx) }

func (s *Swap) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	return s.current().GetUserByEmail(ctx, email)
}
func (s *Swap) GetUserByID(ctx context.Context, id string) (*models.User, error) {
	return s.current().GetUserByID(ctx, id)
}
func (s *Swap) CreateUser(ctx context.Context, u *models.User) error {
	return s.current().CreateUser(ctx, u)
}
func (s *Swap) UpsertUser(ctx context.Context, u *models.User) error {
	return s.current().UpsertUser(ctx, u)
}
func (s *Swap) UpdateUserTOTP(ctx context.Context, userID, secret string, enabled bool) error {
	return s.current().UpdateUserTOTP(ctx, userID, secret, enabled)
}
func (s *Swap) EnsureDevAdmin(ctx context.Context) (*models.User, error) {
	return s.current().EnsureDevAdmin(ctx)
}
func (s *Swap) EnsureAdmin(ctx context.Context, email, password, displayName string) (*models.User, error) {
	return s.current().EnsureAdmin(ctx, email, password, displayName)
}

func (s *Swap) ListOrganizations(ctx context.Context) ([]models.Organization, error) {
	return s.current().ListOrganizations(ctx)
}
func (s *Swap) GetOrganization(ctx context.Context, id string) (*models.Organization, error) {
	return s.current().GetOrganization(ctx, id)
}
func (s *Swap) CreateOrganization(ctx context.Context, org *models.Organization) error {
	return s.current().CreateOrganization(ctx, org)
}
func (s *Swap) ReplaceOrganization(ctx context.Context, org *models.Organization) error {
	return s.current().ReplaceOrganization(ctx, org)
}

func (s *Swap) ListGroups(ctx context.Context, orgID string) ([]models.Group, error) {
	return s.current().ListGroups(ctx, orgID)
}
func (s *Swap) CreateGroup(ctx context.Context, g *models.Group) error {
	return s.current().CreateGroup(ctx, g)
}
func (s *Swap) ReplaceGroup(ctx context.Context, g *models.Group) error {
	return s.current().ReplaceGroup(ctx, g)
}
func (s *Swap) AddGroupMember(ctx context.Context, groupID, userID string) error {
	return s.current().AddGroupMember(ctx, groupID, userID)
}
func (s *Swap) ListUserGroupIDs(ctx context.Context, userID, orgID string) ([]string, error) {
	return s.current().ListUserGroupIDs(ctx, userID, orgID)
}

func (s *Swap) ListFolders(ctx context.Context, orgID string) ([]models.Folder, error) {
	return s.current().ListFolders(ctx, orgID)
}
func (s *Swap) ListPrivateFolders(ctx context.Context, orgID, userID string) ([]models.Folder, error) {
	return s.current().ListPrivateFolders(ctx, orgID, userID)
}
func (s *Swap) EnsurePrivateRoot(ctx context.Context, orgID, userID string) (*models.Folder, error) {
	return s.current().EnsurePrivateRoot(ctx, orgID, userID)
}
func (s *Swap) GetFolder(ctx context.Context, id string) (*models.Folder, error) {
	return s.current().GetFolder(ctx, id)
}
func (s *Swap) CreateFolder(ctx context.Context, f *models.Folder) error {
	return s.current().CreateFolder(ctx, f)
}
func (s *Swap) UpdateFolder(ctx context.Context, f *models.Folder) error {
	return s.current().UpdateFolder(ctx, f)
}
func (s *Swap) ReplaceFolder(ctx context.Context, f *models.Folder) error {
	return s.current().ReplaceFolder(ctx, f)
}
func (s *Swap) DeleteFolder(ctx context.Context, id string) error {
	return s.current().DeleteFolder(ctx, id)
}
func (s *Swap) DeleteFolderTree(ctx context.Context, id string) error {
	return s.current().DeleteFolderTree(ctx, id)
}

func (s *Swap) GetFolderACL(ctx context.Context, folderID string) ([]models.FolderACL, error) {
	return s.current().GetFolderACL(ctx, folderID)
}
func (s *Swap) SetFolderACL(ctx context.Context, acl models.FolderACL) error {
	return s.current().SetFolderACL(ctx, acl)
}
func (s *Swap) EffectiveRole(ctx context.Context, folderID string, groupIDs []string) (models.Role, error) {
	return s.current().EffectiveRole(ctx, folderID, groupIDs)
}

func (s *Swap) ListItems(ctx context.Context, folderID string) ([]models.Item, error) {
	return s.current().ListItems(ctx, folderID)
}
func (s *Swap) ListItemsByOrg(ctx context.Context, orgID string) ([]models.Item, error) {
	return s.current().ListItemsByOrg(ctx, orgID)
}
func (s *Swap) ListPrivateItemsByUser(ctx context.Context, orgID, userID string) ([]models.Item, error) {
	return s.current().ListPrivateItemsByUser(ctx, orgID, userID)
}
func (s *Swap) GetItem(ctx context.Context, id string) (*models.Item, error) {
	return s.current().GetItem(ctx, id)
}
func (s *Swap) CreateItem(ctx context.Context, item *models.Item) error {
	return s.current().CreateItem(ctx, item)
}
func (s *Swap) UpdateItem(ctx context.Context, item *models.Item) error {
	return s.current().UpdateItem(ctx, item)
}
func (s *Swap) ReplaceItem(ctx context.Context, item *models.Item) error {
	return s.current().ReplaceItem(ctx, item)
}
func (s *Swap) DeleteItem(ctx context.Context, id string) error {
	return s.current().DeleteItem(ctx, id)
}
func (s *Swap) ListItemsSince(ctx context.Context, since time.Time) ([]models.Item, error) {
	return s.current().ListItemsSince(ctx, since)
}
func (s *Swap) ListFoldersSince(ctx context.Context, since time.Time) ([]models.Folder, error) {
	return s.current().ListFoldersSince(ctx, since)
}

func (s *Swap) AppendAudit(ctx context.Context, event *models.AuditEvent) error {
	return s.current().AppendAudit(ctx, event)
}
func (s *Swap) ListAudit(ctx context.Context, limit, offset int) ([]models.AuditEvent, error) {
	return s.current().ListAudit(ctx, limit, offset)
}
func (s *Swap) LastAuditHash(ctx context.Context) (string, error) {
	return s.current().LastAuditHash(ctx)
}

func (s *Swap) EnqueueItemOutbox(ctx context.Context, entry *models.ItemOutboxEntry) error {
	return s.current().EnqueueItemOutbox(ctx, entry)
}
func (s *Swap) FlushItemOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error {
	return s.current().FlushItemOutbox(ctx, entries)
}
func (s *Swap) ListItemOutbox(ctx context.Context) ([]models.ItemOutboxEntry, error) {
	return s.current().ListItemOutbox(ctx)
}
func (s *Swap) ClearItemOutbox(ctx context.Context, ids []string) error {
	return s.current().ClearItemOutbox(ctx, ids)
}
func (s *Swap) GetUserVault(ctx context.Context, userID string) (*models.VaultSnapshot, error) {
	return s.current().GetUserVault(ctx, userID)
}
func (s *Swap) PutUserVault(ctx context.Context, snap *models.VaultSnapshot) error {
	return s.current().PutUserVault(ctx, snap)
}
