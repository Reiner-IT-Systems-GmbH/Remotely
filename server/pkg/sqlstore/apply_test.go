package sqlstore_test

import (
	"context"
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
