package sqlstore_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/store"
	"github.com/rhw/remotely/server/pkg/sync"
)

func TestApplySyncDeltaCopiesCatalog(t *testing.T) {
	dir := t.TempDir()
	src, err := sqlstore.Open(filepath.Join(dir, "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	if _, err := src.EnsureDevAdmin(context.Background()); err != nil {
		t.Fatal(err)
	}
	dst, err := sqlstore.Open(filepath.Join(dir, "dst.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	delta, err := sync.NewService(src).Delta(context.Background(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(delta.Organizations) == 0 || len(delta.Folders) == 0 {
		t.Fatalf("expected seed catalog, got %+v", delta)
	}
	if err := store.ApplySyncDelta(context.Background(), dst, delta); err != nil {
		t.Fatal(err)
	}
	orgs, err := dst.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatalf("dst orgs %v %v", orgs, err)
	}
	folders, err := dst.ListFolders(context.Background(), orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatalf("dst folders %v %v", folders, err)
	}
}

func TestUpsertUser(t *testing.T) {
	dir := t.TempDir()
	st, err := sqlstore.Open(filepath.Join(dir, "u.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	u := &models.User{ID: "u1", Email: "a@b.c", DisplayName: "A", PasswordHash: "x", RowVersion: 1, UpdatedAt: now, CreatedAt: now}
	if err := st.UpsertUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	u.DisplayName = "B"
	u.PasswordHash = "y"
	if err := st.UpsertUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetUserByEmail(context.Background(), "a@b.c")
	if err != nil || got.DisplayName != "B" || got.PasswordHash != "y" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestApplySyncDeltaKeepsNewerLocalItem(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "keep.db"))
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
	now := time.Now().UTC()
	older := now.Add(-time.Hour)
	if err := st.CreateItem(ctx, &models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, FolderID: folders[0].ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key","username":"arcnet","private_key":"SECRET"}`),
		VPNMode: models.VPNModeNone, RowVersion: 2, UpdatedAt: now, CreatedAt: older,
	}); err != nil {
		t.Fatal(err)
	}
	incoming := models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, FolderID: folders[0].ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key","public_key":"ssh-ed25519 AAAA"}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: older, CreatedAt: older,
	}
	if err := store.ApplySyncDelta(ctx, st, &models.SyncDelta{Items: []models.Item{incoming}}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetItem(ctx, "cred-ssh")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	_ = json.Unmarshal(got.Settings, &raw)
	if raw["private_key"] != "SECRET" || got.RowVersion != 2 {
		t.Fatalf("sync clobbered local secrets %+v rv=%d", raw, got.RowVersion)
	}
}

func TestApplySyncDeltaSkipsPendingOutbox(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "outbox.db"))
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
	now := time.Now().UTC()
	if err := st.CreateItem(ctx, &models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, FolderID: folders[0].ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key","username":"arcnet","private_key":"SECRET"}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: "e1", ItemID: "cred-ssh", Operation: "item.upsert",
		Payload: []byte(`{}`), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	incoming := models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, FolderID: folders[0].ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key"}`),
		VPNMode: models.VPNModeNone, RowVersion: 9, UpdatedAt: now.Add(time.Hour), CreatedAt: now,
	}
	if err := store.ApplySyncDelta(ctx, st, &models.SyncDelta{Items: []models.Item{incoming}}); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetItem(ctx, "cred-ssh")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	_ = json.Unmarshal(got.Settings, &raw)
	if raw["private_key"] != "SECRET" {
		t.Fatalf("pending outbox item was replaced %+v", raw)
	}
}

func TestApplySyncDeltaKeepsLocalImport(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "import-keep.db"))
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
	imported := models.Folder{
		ID: "imp-1", OrgID: orgs[0].ID, ParentID: &root.ID, Name: "#10091 AVB",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := st.CreateFolder(ctx, &imported); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: "e-root", ItemID: root.ID, Operation: "folder.upsert",
		Payload: []byte(`{"id":"` + root.ID + `"}`), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: "e-imp", ItemID: imported.ID, Operation: "folder.upsert",
		Payload: []byte(`{"id":"imp-1"}`), CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	delta := &models.SyncDelta{
		Organizations: orgs,
		Folders: []models.Folder{{
			ID: root.ID, OrgID: orgs[0].ID, Name: "Connections",
			IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
			RowVersion: 1, UpdatedAt: now.Add(-time.Hour), CreatedAt: now.Add(-time.Hour),
		}},
	}
	if err := store.ApplySyncDelta(ctx, st, delta); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListFolders(ctx, orgs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range got {
		if f.ID == "imp-1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("import folder gone after sync, folders=%d", len(got))
	}
}
