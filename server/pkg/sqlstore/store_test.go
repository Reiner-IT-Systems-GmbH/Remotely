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

func TestEnsureAdminCustom(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	user, err := st.EnsureAdmin(context.Background(), "ops@example.com", "s3cret-pass", "Ops")
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "ops@example.com" || user.DisplayName != "Ops" || !user.IsAdmin {
		t.Fatalf("unexpected user %+v", user)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte("s3cret-pass")); err != nil {
		t.Fatal("password hash mismatch")
	}
	again, err := st.EnsureAdmin(context.Background(), "ops@example.com", "other-pass", "Nope")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != user.ID {
		t.Fatal("expected existing user, not a second admin")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(again.PasswordHash), []byte("s3cret-pass")); err != nil {
		t.Fatal("bootstrap must not reset an existing password")
	}
}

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

func TestEnsurePrivateRootMergesDuplicates(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "priv.db"))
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
	empty := &models.Folder{
		ID: "empty-root", OrgID: orgs[0].ID, OwnerUserID: &user.ID, Name: "Private",
		IconKind: models.IconKindLucide, IconRef: "lock", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	full := &models.Folder{
		ID: "full-root", OrgID: orgs[0].ID, OwnerUserID: &user.ID, Name: "Private",
		IconKind: models.IconKindLucide, IconRef: "lock", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := st.CreateFolder(context.Background(), empty); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateFolder(context.Background(), full); err != nil {
		t.Fatal(err)
	}
	pid := full.ID
	child := &models.Folder{
		ID: "pws", OrgID: orgs[0].ID, OwnerUserID: &user.ID, ParentID: &pid, Name: "PWs",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := st.CreateFolder(context.Background(), child); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "cred", OrgID: orgs[0].ID, OwnerUserID: &user.ID, FolderID: full.ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential, Settings: []byte(`{}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	root, err := st.EnsurePrivateRoot(context.Background(), orgs[0].ID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if root.ID != "full-root" {
		t.Fatalf("canonical root %s", root.ID)
	}
	if _, err := st.GetFolder(context.Background(), "empty-root"); err == nil {
		t.Fatal("empty duplicate root should be merged away")
	}
	got, err := st.GetFolder(context.Background(), "pws")
	if err != nil || got.ParentID == nil || *got.ParentID != "full-root" {
		t.Fatalf("child parent %+v %v", got, err)
	}
	it, err := st.GetItem(context.Background(), "cred")
	if err != nil || it.FolderID != "full-root" {
		t.Fatalf("item folder %+v %v", it, err)
	}
}

func TestFlushItemOutboxRemapsMissingPrivateFolder(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "flush-priv.db"))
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
	item := models.Item{
		ID: "arcnet", OrgID: orgs[0].ID, OwnerUserID: &user.ID, FolderID: "missing-local-root",
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential, Settings: []byte(`{}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	payload, _ := json.Marshal(item)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := st.FlushItemOutbox(ctx, []models.ItemOutboxEntry{
		{ID: "e-item", ItemID: item.ID, Operation: "item.upsert", Payload: payload, CreatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetItem(context.Background(), item.ID)
	if err != nil {
		t.Fatal(err)
	}
	root, err := st.EnsurePrivateRoot(context.Background(), orgs[0].ID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FolderID != root.ID {
		t.Fatalf("item folder %s want private root %s", got.FolderID, root.ID)
	}
}

func TestDeleteFolderTreeRecursive(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "deltree.db"))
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
	folders, err := st.ListFolders(context.Background(), orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatal(err)
	}
	rootID := folders[0].ID
	now := user.CreatedAt
	parentID := rootID
	midID := "mid-folder"
	leafID := "leaf-folder"
	if err := st.CreateFolder(context.Background(), &models.Folder{
		ID: midID, OrgID: orgs[0].ID, ParentID: &parentID, Name: "Kunden",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	mid := midID
	if err := st.CreateFolder(context.Background(), &models.Folder{
		ID: leafID, OrgID: orgs[0].ID, ParentID: &mid, Name: "Nested",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "item-mid", OrgID: orgs[0].ID, FolderID: midID, Name: "Mid SSH",
		Type: models.ItemTypeSSH, Settings: []byte(`{}`), VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "item-leaf", OrgID: orgs[0].ID, FolderID: leafID, Name: "Leaf RDP",
		Type: models.ItemTypeRDP, Settings: []byte(`{}`), VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteFolderTree(context.Background(), midID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetFolder(context.Background(), midID); err == nil {
		t.Fatal("mid folder still present")
	}
	if _, err := st.GetFolder(context.Background(), leafID); err == nil {
		t.Fatal("leaf folder still present")
	}
	if _, err := st.GetItem(context.Background(), "item-mid"); err == nil {
		t.Fatal("mid item still present")
	}
	if _, err := st.GetItem(context.Background(), "item-leaf"); err == nil {
		t.Fatal("leaf item still present")
	}
	if _, err := st.GetFolder(context.Background(), rootID); err != nil {
		t.Fatal("root folder was deleted")
	}
}

func TestOutboxEmptyPayloadRoundTrip(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "empty-outbox.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: "del-1", ItemID: "gone", Operation: "delete", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := st.ListItemOutbox(ctx)
	if err != nil || len(entries) != 1 {
		t.Fatalf("%+v %v", entries, err)
	}
	if _, err := json.Marshal(entries); err != nil {
		t.Fatalf("empty delete payload must marshal: %v", err)
	}
}

func TestReplaceDoesNotCascadeWipe(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "replace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.EnsureDevAdmin(ctx); err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	folders, err := st.ListFolders(ctx, orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatal(err)
	}
	root := folders[0]
	now := time.Now().UTC()
	child := models.Folder{
		ID: "child-1", OrgID: orgs[0].ID, ParentID: &root.ID, Name: "Kunden",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := st.CreateFolder(ctx, &child); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(ctx, &models.Item{
		ID: "item-1", OrgID: orgs[0].ID, FolderID: child.ID, Name: "DC",
		Type: models.ItemTypeRDP, Settings: []byte(`{}`), VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	orgs[0].Name = "RHW"
	if err := st.ReplaceOrganization(ctx, &orgs[0]); err != nil {
		t.Fatal(err)
	}
	root.Name = "Connections"
	if err := st.ReplaceFolder(ctx, &root); err != nil {
		t.Fatal(err)
	}

	gotFolders, err := st.ListFolders(ctx, orgs[0].ID)
	if err != nil || len(gotFolders) < 2 {
		t.Fatalf("replace wiped catalog folders=%d err=%v", len(gotFolders), err)
	}
	if _, err := st.GetItem(ctx, "item-1"); err != nil {
		t.Fatalf("replace wiped item: %v", err)
	}
}
