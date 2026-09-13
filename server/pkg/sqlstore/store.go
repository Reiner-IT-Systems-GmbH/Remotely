package sqlstore

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
	_ "modernc.org/sqlite"

	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

type Store struct {
	db      *sql.DB
	dialect string
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, dialect: "sqlite3"}
	if err := s.runMigrations("sqlite3"); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func OpenWithDB(db *sql.DB, dialect string) (*Store, error) {
	if dialect == "" {
		dialect = "sqlite3"
	}
	s := &Store{db: db, dialect: dialect}
	if err := s.runMigrations(dialect); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) runMigrations(dialect string) error {
	goose.SetBaseFS(embedMigrations)
	if err := goose.SetDialect(dialect); err != nil {
		return err
	}
	return goose.Up(s.db, "migrations")
}

func (s *Store) Close() error                      { return s.db.Close() }
func (s *Store) Migrate(ctx context.Context) error { return nil }

func (s *Store) EnsureDevAdmin(ctx context.Context) (*models.User, error) {
	return s.EnsureAdmin(ctx, "admin@localhost", "admin", "Admin")
}

func (s *Store) EnsureAdmin(ctx context.Context, email, password, displayName string) (*models.User, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	displayName = strings.TrimSpace(displayName)
	if email == "" || password == "" {
		return nil, errors.New("bootstrap admin email and password are required")
	}
	if displayName == "" {
		displayName = "Admin"
	}
	u, err := s.GetUserByEmail(ctx, email)
	if err == nil {
		return u, nil
	}
	hash, err := auth.NewService(s).HashPassword(password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}
	user := &models.User{
		ID:           uuid.NewString(),
		Email:        email,
		DisplayName:  displayName,
		PasswordHash: hash,
		IsAdmin:      true,
		RowVersion:   1,
		UpdatedAt:    time.Now().UTC(),
		CreatedAt:    time.Now().UTC(),
	}
	if err := s.CreateUser(ctx, user); err != nil {
		return nil, err
	}
	org := &models.Organization{
		ID: uuid.NewString(), Name: "Default Org", Slug: "default",
		RowVersion: 1, UpdatedAt: time.Now().UTC(), CreatedAt: time.Now().UTC(),
	}
	if err := s.CreateOrganization(ctx, org); err != nil {
		return nil, err
	}
	grp := &models.Group{
		ID: uuid.NewString(), OrgID: org.ID, Name: "Administrators",
		RowVersion: 1, UpdatedAt: time.Now().UTC(), CreatedAt: time.Now().UTC(),
	}
	if err := s.CreateGroup(ctx, grp); err != nil {
		return nil, err
	}
	_ = s.AddGroupMember(ctx, grp.ID, user.ID)
	root := &models.Folder{
		ID: uuid.NewString(), OrgID: org.ID, Name: "Connections",
		IconKind: models.IconKindLucide, IconRef: "server",
		RowVersion: 1, UpdatedAt: time.Now().UTC(), CreatedAt: time.Now().UTC(),
	}
	if err := s.CreateFolder(ctx, root); err != nil {
		return nil, err
	}
	_ = s.SetFolderACL(ctx, models.FolderACL{FolderID: root.ID, GroupID: grp.ID, Role: models.RoleAdmin})
	return user, nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,email,display_name,password_hash,is_admin,totp_secret,totp_enabled,row_version,updated_at,created_at FROM users WHERE email=?`, email)
	return scanUser(row)
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*models.User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,email,display_name,password_hash,is_admin,totp_secret,totp_enabled,row_version,updated_at,created_at FROM users WHERE id=?`, id)
	return scanUser(row)
}

func scanUser(row *sql.Row) (*models.User, error) {
	var u models.User
	var isAdmin, totpEnabled int
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.PasswordHash, &isAdmin, &u.TOTPSecret, &totpEnabled, &u.RowVersion, &u.UpdatedAt, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.IsAdmin = isAdmin == 1
	u.TOTPEnabled = totpEnabled == 1
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, u *models.User) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO users (id,email,display_name,password_hash,is_admin,totp_secret,totp_enabled,row_version,updated_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Email, u.DisplayName, u.PasswordHash, boolInt(u.IsAdmin), u.TOTPSecret, boolInt(u.TOTPEnabled), u.RowVersion, u.UpdatedAt, u.CreatedAt)
	return err
}

func (s *Store) UpsertUser(ctx context.Context, u *models.User) error {
	if _, err := s.GetUserByID(ctx, u.ID); err == nil {
		_, err = s.db.ExecContext(ctx, `UPDATE users SET email=?, display_name=?, password_hash=?, is_admin=?, updated_at=? WHERE id=?`,
			u.Email, u.DisplayName, u.PasswordHash, boolInt(u.IsAdmin), time.Now().UTC(), u.ID)
		return err
	}
	if existing, err := s.GetUserByEmail(ctx, u.Email); err == nil {
		_, err = s.db.ExecContext(ctx, `UPDATE users SET id=?, display_name=?, password_hash=?, is_admin=?, updated_at=? WHERE email=?`,
			u.ID, u.DisplayName, u.PasswordHash, boolInt(u.IsAdmin), time.Now().UTC(), existing.Email)
		return err
	}
	return s.CreateUser(ctx, u)
}

func (s *Store) UpdateUserTOTP(ctx context.Context, userID, secret string, enabled bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE users SET totp_secret=?, totp_enabled=?, updated_at=? WHERE id=?`, secret, boolInt(enabled), time.Now().UTC(), userID)
	return err
}

func (s *Store) ListOrganizations(ctx context.Context) ([]models.Organization, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,slug,row_version,updated_at,created_at FROM organizations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Organization
	for rows.Next() {
		var o models.Organization
		if err := rows.Scan(&o.ID, &o.Name, &o.Slug, &o.RowVersion, &o.UpdatedAt, &o.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *Store) GetOrganization(ctx context.Context, id string) (*models.Organization, error) {
	var o models.Organization
	err := s.db.QueryRowContext(ctx, `SELECT id,name,slug,row_version,updated_at,created_at FROM organizations WHERE id=?`, id).
		Scan(&o.ID, &o.Name, &o.Slug, &o.RowVersion, &o.UpdatedAt, &o.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &o, nil
}

func (s *Store) CreateOrganization(ctx context.Context, org *models.Organization) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO organizations (id,name,slug,row_version,updated_at,created_at) VALUES (?,?,?,?,?,?)`,
		org.ID, org.Name, org.Slug, org.RowVersion, org.UpdatedAt, org.CreatedAt)
	return err
}

func (s *Store) ReplaceOrganization(ctx context.Context, org *models.Organization) error {
	return s.execUpsert(ctx, "organizations",
		[]string{"id", "name", "slug", "row_version", "updated_at", "created_at"},
		"id", []string{"name", "slug", "row_version", "updated_at"},
		org.ID, org.Name, org.Slug, org.RowVersion, org.UpdatedAt, org.CreatedAt)
}

func (s *Store) ListGroups(ctx context.Context, orgID string) ([]models.Group, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,org_id,name,row_version,updated_at,created_at FROM groups WHERE org_id=?`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.Group
	for rows.Next() {
		var g models.Group
		if err := rows.Scan(&g.ID, &g.OrgID, &g.Name, &g.RowVersion, &g.UpdatedAt, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) CreateGroup(ctx context.Context, g *models.Group) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO groups (id,org_id,name,row_version,updated_at,created_at) VALUES (?,?,?,?,?,?)`,
		g.ID, g.OrgID, g.Name, g.RowVersion, g.UpdatedAt, g.CreatedAt)
	return err
}

func (s *Store) ReplaceGroup(ctx context.Context, g *models.Group) error {
	return s.execUpsert(ctx, "groups",
		[]string{"id", "org_id", "name", "row_version", "updated_at", "created_at"},
		"id", []string{"org_id", "name", "row_version", "updated_at"},
		g.ID, g.OrgID, g.Name, g.RowVersion, g.UpdatedAt, g.CreatedAt)
}

func (s *Store) upsertACL(ctx context.Context, acl models.FolderACL) error {
	if s.dialect == "mysql" {
		_, err := s.db.ExecContext(ctx, `REPLACE INTO folder_acl (folder_id,group_id,role) VALUES (?,?,?)`, acl.FolderID, acl.GroupID, acl.Role)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR REPLACE INTO folder_acl (folder_id,group_id,role) VALUES (?,?,?)`, acl.FolderID, acl.GroupID, acl.Role)
	return err
}

func (s *Store) insertIgnoreGroupMember(ctx context.Context, groupID, userID string) error {
	if s.dialect == "mysql" {
		_, err := s.db.ExecContext(ctx, `INSERT IGNORE INTO group_members (group_id,user_id) VALUES (?,?)`, groupID, userID)
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO group_members (group_id,user_id) VALUES (?,?)`, groupID, userID)
	return err
}

func (s *Store) AddGroupMember(ctx context.Context, groupID, userID string) error {
	return s.insertIgnoreGroupMember(ctx, groupID, userID)
}

func (s *Store) ListUserGroupIDs(ctx context.Context, userID, orgID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT gm.group_id FROM group_members gm JOIN groups g ON g.id=gm.group_id WHERE gm.user_id=? AND g.org_id=?`, userID, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

const folderCols = `id,org_id,owner_user_id,parent_id,name,icon_kind,icon_ref,vpn_mode,vpn_item_id,row_version,updated_at,created_at`

func (s *Store) ListFolders(ctx context.Context, orgID string) ([]models.Folder, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+folderCols+` FROM folders WHERE org_id=? AND owner_user_id IS NULL ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFolders(rows)
}

func (s *Store) ListPrivateFolders(ctx context.Context, orgID, userID string) ([]models.Folder, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+folderCols+` FROM folders WHERE org_id=? AND owner_user_id=? ORDER BY name`, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFolders(rows)
}

func scanFolders(rows *sql.Rows) ([]models.Folder, error) {
	var out []models.Folder
	for rows.Next() {
		f, err := scanFolder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

type folderScanner interface {
	Scan(dest ...any) error
}

func scanFolder(row folderScanner) (models.Folder, error) {
	var f models.Folder
	var parent, vpnID, owner sql.NullString
	var vpnMode string
	err := row.Scan(&f.ID, &f.OrgID, &owner, &parent, &f.Name, &f.IconKind, &f.IconRef, &vpnMode, &vpnID, &f.RowVersion, &f.UpdatedAt, &f.CreatedAt)
	if err != nil {
		return f, err
	}
	if owner.Valid {
		f.OwnerUserID = &owner.String
	}
	if parent.Valid {
		f.ParentID = &parent.String
	}
	f.VPNMode = models.VPNMode(vpnMode)
	if f.VPNMode == "" {
		f.VPNMode = models.VPNModeInherit
	}
	if vpnID.Valid {
		f.VPNItemID = &vpnID.String
	}
	return f, nil
}

func (s *Store) GetFolder(ctx context.Context, id string) (*models.Folder, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+folderCols+` FROM folders WHERE id=?`, id)
	f, err := scanFolder(row)
	if err != nil {
		return nil, err
	}
	return &f, nil
}

func (s *Store) CreateFolder(ctx context.Context, f *models.Folder) error {
	if f.VPNMode == "" {
		f.VPNMode = models.VPNModeInherit
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO folders (id,org_id,owner_user_id,parent_id,name,icon_kind,icon_ref,vpn_mode,vpn_item_id,row_version,updated_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, f.OrgID, f.OwnerUserID, f.ParentID, f.Name, f.IconKind, f.IconRef, f.VPNMode, f.VPNItemID, f.RowVersion, f.UpdatedAt, f.CreatedAt)
	return err
}

func (s *Store) UpdateFolder(ctx context.Context, f *models.Folder) error {
	if f.VPNMode == "" {
		f.VPNMode = models.VPNModeInherit
	}
	res, err := s.db.ExecContext(ctx, `UPDATE folders SET parent_id=?, name=?, icon_kind=?, icon_ref=?, vpn_mode=?, vpn_item_id=?, row_version=row_version+1, updated_at=? WHERE id=? AND row_version=?`,
		f.ParentID, f.Name, f.IconKind, f.IconRef, f.VPNMode, f.VPNItemID, time.Now().UTC(), f.ID, f.RowVersion)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("conflict: folder version mismatch")
	}
	return nil
}

func (s *Store) ReplaceFolder(ctx context.Context, f *models.Folder) error {
	if f.VPNMode == "" {
		f.VPNMode = models.VPNModeInherit
	}
	return s.execUpsert(ctx, "folders",
		[]string{"id", "org_id", "owner_user_id", "parent_id", "name", "icon_kind", "icon_ref", "vpn_mode", "vpn_item_id", "row_version", "updated_at", "created_at"},
		"id", []string{"org_id", "owner_user_id", "parent_id", "name", "icon_kind", "icon_ref", "vpn_mode", "vpn_item_id", "row_version", "updated_at"},
		f.ID, f.OrgID, f.OwnerUserID, f.ParentID, f.Name, f.IconKind, f.IconRef, f.VPNMode, f.VPNItemID, f.RowVersion, f.UpdatedAt, f.CreatedAt)
}

func (s *Store) DeleteFolder(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM folders WHERE id=?`, id)
	return err
}

func (s *Store) DeleteFolderTree(ctx context.Context, id string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM folders WHERE parent_id=?`, id)
	if err != nil {
		return err
	}
	var children []string
	for rows.Next() {
		var cid string
		if err := rows.Scan(&cid); err != nil {
			rows.Close()
			return err
		}
		children = append(children, cid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, cid := range children {
		if err := s.DeleteFolderTree(ctx, cid); err != nil {
			return err
		}
	}
	return s.DeleteFolder(ctx, id)
}

func (s *Store) GetFolderACL(ctx context.Context, folderID string) ([]models.FolderACL, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT folder_id,group_id,role FROM folder_acl WHERE folder_id=?`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.FolderACL
	for rows.Next() {
		var a models.FolderACL
		if err := rows.Scan(&a.FolderID, &a.GroupID, &a.Role); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetFolderACL(ctx context.Context, acl models.FolderACL) error {
	return s.upsertACL(ctx, acl)
}

func (s *Store) EffectiveRole(ctx context.Context, folderID string, groupIDs []string) (models.Role, error) {
	if len(groupIDs) == 0 {
		return "", errors.New("access denied")
	}
	f, err := s.GetFolder(ctx, folderID)
	if err != nil {
		return "", err
	}
	role, err := s.effectiveRoleWalk(ctx, f, groupIDs)
	if err != nil {
		return "", err
	}
	if role == "" {
		return "", errors.New("access denied")
	}
	return role, nil
}

func (s *Store) effectiveRoleWalk(ctx context.Context, f *models.Folder, groupIDs []string) (models.Role, error) {
	acls, err := s.GetFolderACL(ctx, f.ID)
	if err != nil {
		return "", err
	}
	best := roleRank("")
	for _, acl := range acls {
		for _, gid := range groupIDs {
			if acl.GroupID == gid {
				if r := roleRank(acl.Role); r > best {
					best = r
				}
			}
		}
	}
	if best > 0 {
		return rankRole(best), nil
	}
	if f.ParentID != nil {
		parent, err := s.GetFolder(ctx, *f.ParentID)
		if err != nil {
			return "", err
		}
		return s.effectiveRoleWalk(ctx, parent, groupIDs)
	}
	return "", nil
}

func roleRank(r models.Role) int {
	switch r {
	case models.RoleAdmin:
		return 3
	case models.RoleManager:
		return 2
	case models.RoleTechnician:
		return 1
	default:
		return 0
	}
}

func rankRole(n int) models.Role {
	switch n {
	case 3:
		return models.RoleAdmin
	case 2:
		return models.RoleManager
	default:
		return models.RoleTechnician
	}
}

const itemCols = `id,org_id,owner_user_id,folder_id,name,type,settings,credential_cipher_id,vpn_item_id,config_cipher_id,vpn_mode,row_version,updated_at,created_at`

func (s *Store) ListItems(ctx context.Context, folderID string) ([]models.Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE folder_id=? ORDER BY name`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItems(rows)
}

func (s *Store) ListItemsByOrg(ctx context.Context, orgID string) ([]models.Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE org_id=? AND owner_user_id IS NULL ORDER BY name`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItems(rows)
}

func (s *Store) ListPrivateItemsByUser(ctx context.Context, orgID, userID string) ([]models.Item, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE org_id=? AND owner_user_id=? ORDER BY name`, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItems(rows)
}

func scanItems(rows *sql.Rows) ([]models.Item, error) {
	var out []models.Item
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

type itemScanner interface {
	Scan(dest ...any) error
}

func scanItem(row itemScanner) (models.Item, error) {
	var it models.Item
	var settings, vpnMode string
	var cred, vpn, cfg, owner sql.NullString
	err := row.Scan(&it.ID, &it.OrgID, &owner, &it.FolderID, &it.Name, &it.Type, &settings, &cred, &vpn, &cfg, &vpnMode, &it.RowVersion, &it.UpdatedAt, &it.CreatedAt)
	if err != nil {
		return it, err
	}
	if owner.Valid {
		it.OwnerUserID = &owner.String
	}
	it.Settings = json.RawMessage(settings)
	if len(bytes.TrimSpace(it.Settings)) == 0 {
		it.Settings = json.RawMessage(`{}`)
	}
	it.VPNMode = models.VPNMode(vpnMode)
	if it.VPNMode == "" {
		it.VPNMode = models.VPNModeInherit
	}
	if cred.Valid {
		it.CredentialCipherID = &cred.String
	}
	if vpn.Valid {
		it.VPNItemID = &vpn.String
	}
	if cfg.Valid {
		it.ConfigCipherID = &cfg.String
	}
	return it, nil
}

func (s *Store) GetItem(ctx context.Context, id string) (*models.Item, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+itemCols+` FROM items WHERE id=?`, id)
	it, err := scanItem(row)
	if err != nil {
		return nil, err
	}
	return &it, nil
}

func (s *Store) CreateItem(ctx context.Context, item *models.Item) error {
	if item.VPNMode == "" {
		item.VPNMode = models.VPNModeInherit
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO items (id,org_id,owner_user_id,folder_id,name,type,settings,credential_cipher_id,vpn_item_id,config_cipher_id,vpn_mode,row_version,updated_at,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		item.ID, item.OrgID, item.OwnerUserID, item.FolderID, item.Name, item.Type, string(item.Settings), item.CredentialCipherID, item.VPNItemID, item.ConfigCipherID, item.VPNMode, item.RowVersion, item.UpdatedAt, item.CreatedAt)
	return err
}

func (s *Store) UpdateItem(ctx context.Context, item *models.Item) error {
	if item.VPNMode == "" {
		item.VPNMode = models.VPNModeInherit
	}
	res, err := s.db.ExecContext(ctx, `UPDATE items SET folder_id=?, name=?, type=?, settings=?, credential_cipher_id=?, vpn_item_id=?, config_cipher_id=?, vpn_mode=?, row_version=row_version+1, updated_at=? WHERE id=? AND row_version=?`,
		item.FolderID, item.Name, item.Type, string(item.Settings), item.CredentialCipherID, item.VPNItemID, item.ConfigCipherID, item.VPNMode, time.Now().UTC(), item.ID, item.RowVersion)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("conflict: item version mismatch")
	}
	return nil
}

func (s *Store) ReplaceItem(ctx context.Context, item *models.Item) error {
	if item.VPNMode == "" {
		item.VPNMode = models.VPNModeInherit
	}
	settings := item.Settings
	if len(settings) == 0 {
		settings = json.RawMessage(`{}`)
	}
	return s.execUpsert(ctx, "items",
		[]string{"id", "org_id", "owner_user_id", "folder_id", "name", "type", "settings", "credential_cipher_id", "vpn_item_id", "config_cipher_id", "vpn_mode", "row_version", "updated_at", "created_at"},
		"id", []string{"org_id", "owner_user_id", "folder_id", "name", "type", "settings", "credential_cipher_id", "vpn_item_id", "config_cipher_id", "vpn_mode", "row_version", "updated_at"},
		item.ID, item.OrgID, item.OwnerUserID, item.FolderID, item.Name, item.Type, string(settings), item.CredentialCipherID, item.VPNItemID, item.ConfigCipherID, item.VPNMode, item.RowVersion, item.UpdatedAt, item.CreatedAt)
}

func (s *Store) DeleteItem(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM items WHERE id=?`, id)
	return err
}

func (s *Store) ListItemsSince(ctx context.Context, since time.Time) ([]models.Item, error) {
	if since.IsZero() {
		rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanItems(rows)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM items WHERE updated_at >= ?`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanItems(rows)
}

func (s *Store) ListFoldersSince(ctx context.Context, since time.Time) ([]models.Folder, error) {
	if since.IsZero() {
		rows, err := s.db.QueryContext(ctx, `SELECT `+folderCols+` FROM folders`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanFolders(rows)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+folderCols+` FROM folders WHERE updated_at >= ?`, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFolders(rows)
}

func (s *Store) AppendAudit(ctx context.Context, event *models.AuditEvent) error {
	event.Timestamp = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events (id,actor_id,action,target,details,device_id,prev_hash,hash,ts) VALUES (?,?,?,?,?,?,?,?,?)`,
		event.ID, event.ActorID, event.Action, event.Target, event.Details, event.DeviceID, event.PrevHash, event.Hash, event.Timestamp)
	return err
}

func (s *Store) ListAudit(ctx context.Context, limit, offset int) ([]models.AuditEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,actor_id,action,target,details,device_id,prev_hash,hash,ts FROM audit_events ORDER BY ts DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.AuditEvent
	for rows.Next() {
		var e models.AuditEvent
		if err := rows.Scan(&e.ID, &e.ActorID, &e.Action, &e.Target, &e.Details, &e.DeviceID, &e.PrevHash, &e.Hash, &e.Timestamp); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) LastAuditHash(ctx context.Context) (string, error) {
	var hash sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT hash FROM audit_events ORDER BY ts DESC LIMIT 1`).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) || !hash.Valid {
		return "", nil
	}
	return hash.String, err
}

func (s *Store) EnqueueItemOutbox(ctx context.Context, entry *models.ItemOutboxEntry) error {
	payload := models.NormalizeRawJSON(entry.Payload)
	_, err := s.db.ExecContext(ctx, `INSERT INTO item_outbox (id,item_id,operation,payload,created_at) VALUES (?,?,?,?,?)`,
		entry.ID, entry.ItemID, entry.Operation, string(payload), entry.CreatedAt)
	return err
}

func (s *Store) FlushItemOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error {
	// SQLite MaxOpenConns=1: never BeginTx around ReplaceFolder/ReplaceItem.
	var folderEntries, other []models.ItemOutboxEntry
	for _, e := range entries {
		if e.Operation == "folder.upsert" {
			folderEntries = append(folderEntries, e)
			continue
		}
		other = append(other, e)
	}
	folders := make([]models.Folder, 0, len(folderEntries))
	byID := make(map[string]models.ItemOutboxEntry, len(folderEntries))
	for _, e := range folderEntries {
		var folder models.Folder
		if err := json.Unmarshal(e.Payload, &folder); err != nil {
			return err
		}
		if id := s.existingOrgID(ctx, folder.OrgID); id != "" {
			folder.OrgID = id
		}
		folders = append(folders, folder)
		byID[folder.ID] = e
	}
	known := map[string]struct{}{}
	for _, f := range store.OrderFolders(folders) {
		if err := s.fixFolderParent(ctx, &f, known); err != nil {
			return err
		}
		if err := s.ReplaceFolder(ctx, &f); err != nil {
			return err
		}
		known[f.ID] = struct{}{}
		if e, ok := byID[f.ID]; ok {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM item_outbox WHERE id=?`, e.ID); err != nil {
				return err
			}
		}
	}
	for _, e := range other {
		if err := s.flushOutboxEntry(ctx, e, known); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM item_outbox WHERE id=?`, e.ID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) fixFolderParent(ctx context.Context, f *models.Folder, known map[string]struct{}) error {
	if f.ParentID == nil || *f.ParentID == "" {
		return nil
	}
	pid := *f.ParentID
	if _, ok := known[pid]; ok || s.folderExists(ctx, pid) {
		return nil
	}
	if f.OwnerUserID != nil && *f.OwnerUserID != "" {
		root, err := s.EnsurePrivateRoot(ctx, f.OrgID, *f.OwnerUserID)
		if err != nil {
			return err
		}
		if root.ID == f.ID {
			f.ParentID = nil
			return nil
		}
		f.ParentID = &root.ID
		return nil
	}
	f.ParentID = nil
	return nil
}

func (s *Store) flushOutboxEntry(ctx context.Context, e models.ItemOutboxEntry, known map[string]struct{}) error {
	switch e.Operation {
	case "create", "update", "item.upsert":
		var item models.Item
		if err := json.Unmarshal(e.Payload, &item); err != nil {
			return err
		}
		if id := s.existingOrgID(ctx, item.OrgID); id != "" {
			item.OrgID = id
		}
		if err := s.fixItemFolder(ctx, &item, known); err != nil {
			return err
		}
		switch e.Operation {
		case "item.upsert":
			return s.ReplaceItem(ctx, &item)
		case "create":
			if existing, err := s.GetItem(ctx, item.ID); err == nil && existing != nil {
				return s.ReplaceItem(ctx, &item)
			}
			return s.CreateItem(ctx, &item)
		default:
			return s.UpdateItem(ctx, &item)
		}
	case "delete":
		return s.DeleteItem(ctx, e.ItemID)
	case "folder.delete":
		return s.DeleteFolderTree(ctx, e.ItemID)
	default:
		return fmt.Errorf("unknown operation %s", e.Operation)
	}
}

func (s *Store) fixItemFolder(ctx context.Context, item *models.Item, known map[string]struct{}) error {
	if _, ok := known[item.FolderID]; ok || s.folderExists(ctx, item.FolderID) {
		return nil
	}
	if item.OwnerUserID != nil && *item.OwnerUserID != "" {
		root, err := s.EnsurePrivateRoot(ctx, item.OrgID, *item.OwnerUserID)
		if err != nil {
			return err
		}
		item.FolderID = root.ID
		return nil
	}
	folders, err := s.ListFolders(ctx, item.OrgID)
	if err != nil {
		return err
	}
	for i := range folders {
		f := folders[i]
		if (f.ParentID == nil || *f.ParentID == "") && f.Name == "Connections" {
			item.FolderID = f.ID
			return nil
		}
	}
	if len(folders) > 0 {
		item.FolderID = folders[0].ID
	}
	return nil
}

func (s *Store) ListItemOutbox(ctx context.Context) ([]models.ItemOutboxEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,item_id,operation,payload,created_at FROM item_outbox ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []models.ItemOutboxEntry
	for rows.Next() {
		var e models.ItemOutboxEntry
		var payload string
		if err := rows.Scan(&e.ID, &e.ItemID, &e.Operation, &payload, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.Payload = models.NormalizeRawJSON(json.RawMessage(payload))
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) ClearItemOutbox(ctx context.Context, ids []string) error {
	for _, id := range ids {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM item_outbox WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetUserVault(ctx context.Context, userID string) (*models.VaultSnapshot, error) {
	row := s.db.QueryRowContext(ctx, `SELECT user_id,email,protected_key,ciphers,kdf,kdf_iterations,kdf_memory,kdf_parallelism,salt,updated_at FROM user_vault WHERE user_id=?`, userID)
	var snap models.VaultSnapshot
	var ciphers string
	if err := row.Scan(&snap.UserID, &snap.Email, &snap.ProtectedKey, &ciphers, &snap.Kdf, &snap.KdfIterations, &snap.KdfMemory, &snap.KdfParallelism, &snap.Salt, &snap.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	snap.Ciphers = json.RawMessage(ciphers)
	return &snap, nil
}

func (s *Store) PutUserVault(ctx context.Context, snap *models.VaultSnapshot) error {
	if snap == nil || snap.UserID == "" {
		return fmt.Errorf("vault snapshot user required")
	}
	now := time.Now().UTC()
	snap.UpdatedAt = now
	_, err := s.db.ExecContext(ctx, s.replacePrefix()+` user_vault (user_id,email,protected_key,ciphers,kdf,kdf_iterations,kdf_memory,kdf_parallelism,salt,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		snap.UserID, snap.Email, snap.ProtectedKey, string(snap.Ciphers), snap.Kdf, snap.KdfIterations, snap.KdfMemory, snap.KdfParallelism, snap.Salt, now)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) replacePrefix() string {
	if s.dialect == "mysql" {
		return "REPLACE INTO"
	}
	return "INSERT OR REPLACE INTO"
}

// execUpsert writes a row without DELETE+INSERT. SQLite INSERT OR REPLACE and
// MySQL REPLACE fire ON DELETE CASCADE and wipe child folders/items — that
// emptied the desktop sidebar after an import+sync.
func (s *Store) execUpsert(ctx context.Context, table string, cols []string, conflict string, updateCols []string, args ...any) error {
	var b strings.Builder
	b.WriteString("INSERT INTO ")
	b.WriteString(table)
	b.WriteString(" (")
	b.WriteString(strings.Join(cols, ","))
	b.WriteString(") VALUES (")
	for i := range cols {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	b.WriteString(") ")
	if s.dialect == "mysql" {
		b.WriteString("ON DUPLICATE KEY UPDATE ")
		for i, c := range updateCols {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(c)
			b.WriteString("=VALUES(")
			b.WriteString(c)
			b.WriteByte(')')
		}
	} else {
		b.WriteString("ON CONFLICT(")
		b.WriteString(conflict)
		b.WriteString(") DO UPDATE SET ")
		for i, c := range updateCols {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(c)
			b.WriteString("=excluded.")
			b.WriteString(c)
		}
	}
	_, err := s.db.ExecContext(ctx, b.String(), args...)
	return err
}

func (s *Store) existingOrgID(ctx context.Context, want string) string {
	if want != "" {
		if _, err := s.GetOrganization(ctx, want); err == nil {
			return want
		}
	}
	orgs, err := s.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		return want
	}
	return orgs[0].ID
}
