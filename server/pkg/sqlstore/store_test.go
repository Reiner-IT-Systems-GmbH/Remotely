package sqlstore_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"golang.org/x/crypto/bcrypt"
)

func TestEnsureDevAdmin(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "admin@localhost" {
		t.Fatalf("unexpected email %s", user.Email)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte("admin")); err != nil {
		t.Fatal("password hash mismatch")
	}
	orgs, err := st.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatal("expected default org")
	}

	folders, err := st.ListFolders(context.Background(), orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatal("expected root folder")
	}
	root := folders[0]
	if root.VPNMode != "inherit" {
		t.Fatalf("new folder vpn_mode = %q", root.VPNMode)
	}
	if _, err := st.ListItemsByOrg(context.Background(), orgs[0].ID); err != nil {
		t.Fatal(err)
	}

	vpnID := "vpn-1"
	now := user.CreatedAt
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: vpnID, OrgID: orgs[0].ID, FolderID: root.ID, Name: "Site VPN",
		Type: models.ItemTypeVPN, Settings: []byte(`{"provider":"wireguard","config_name":"site"}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	root.VPNMode = models.VPNModeSpecific
	root.VPNItemID = &vpnID
	if err := st.UpdateFolder(context.Background(), &root); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetFolder(context.Background(), root.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.VPNMode != models.VPNModeSpecific || got.VPNItemID == nil || *got.VPNItemID != vpnID {
		t.Fatalf("folder VPN not persisted: %+v", got)
	}
}

func TestUserVaultSnapshotRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "vault.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	missing, err := st.GetUserVault(context.Background(), user.ID)
	if err != nil || missing != nil {
		t.Fatalf("expected empty vault, got %+v %v", missing, err)
	}
	in := &models.VaultSnapshot{
		UserID: user.ID, Email: user.Email, ProtectedKey: "2.wrapped",
		Ciphers: []byte(`[{"Id":"c1"}]`), Kdf: 0, KdfIterations: 600000, Salt: "c2FsdA==",
	}
	if err := st.PutUserVault(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetUserVault(context.Background(), user.ID)
	if err != nil || got == nil {
		t.Fatalf("%+v %v", got, err)
	}
	if got.ProtectedKey != "2.wrapped" || string(got.Ciphers) != `[{"Id":"c1"}]` || got.KdfIterations != 600000 {
		t.Fatalf("round-trip: %+v", got)
	}
	if got.UpdatedAt.IsZero() {
		t.Fatal("expected updated_at")
	}
}

func TestPrivateCatalogIsolatedFromShared(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "scope.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	now := user.CreatedAt
	privFolder := &models.Folder{
		ID: "priv-1", OrgID: orgs[0].ID, OwnerUserID: &user.ID, Name: "Private",
		IconKind: models.IconKindLucide, IconRef: "lock", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := st.CreateFolder(context.Background(), privFolder); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "priv-item", OrgID: orgs[0].ID, OwnerUserID: &user.ID, FolderID: privFolder.ID,
		Name: "My SSH", Type: models.ItemTypeSSH, Settings: []byte(`{}`),
		VPNMode: models.VPNModeInherit, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	sharedFolders, err := st.ListFolders(context.Background(), orgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range sharedFolders {
		if f.ID == privFolder.ID || (f.OwnerUserID != nil && *f.OwnerUserID != "") {
			t.Fatalf("shared list leaked private folder %+v", f)
		}
	}
	privFolders, err := st.ListPrivateFolders(context.Background(), orgs[0].ID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(privFolders) != 1 || privFolders[0].ID != privFolder.ID {
		t.Fatalf("private folders %+v", privFolders)
	}

	sharedItems, err := st.ListItemsByOrg(context.Background(), orgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range sharedItems {
		if it.ID == "priv-item" {
			t.Fatal("shared item list leaked private item")
		}
	}
	privItems, err := st.ListPrivateItemsByUser(context.Background(), orgs[0].ID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(privItems) != 1 || privItems[0].ID != "priv-item" {
		t.Fatalf("private items %+v", privItems)
	}
}

func TestFlushItemOutboxNoDeadlock(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	folder := models.Folder{
		ID: "flush-f1", OrgID: orgs[0].ID, Name: "Pushed",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	item := models.Item{
		ID: "flush-i1", OrgID: orgs[0].ID, FolderID: folder.ID, Name: "SSH",
		Type: models.ItemTypeSSH, Settings: []byte(`{}`), VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	fb, _ := json.Marshal(folder)
	ib, _ := json.Marshal(item)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := st.FlushItemOutbox(ctx, []models.ItemOutboxEntry{
		{ID: "e1", ItemID: folder.ID, Operation: "folder.upsert", Payload: fb, CreatedAt: now},
		{ID: "e2", ItemID: item.ID, Operation: "item.upsert", Payload: ib, CreatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetFolder(context.Background(), folder.ID)
	if err != nil || got.Name != "Pushed" {
		t.Fatalf("folder %+v %v", got, err)
	}
	it, err := st.GetItem(context.Background(), item.ID)
	if err != nil || it.Name != "SSH" {
		t.Fatalf("item %+v %v", it, err)
	}
	_ = user
}
