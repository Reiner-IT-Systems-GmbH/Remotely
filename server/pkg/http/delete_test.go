package http

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/store"
)

func TestParseCatalogSel(t *testing.T) {
	kind, id, ok := parseCatalogSel("folder:abc")
	if !ok || kind != "folder" || id != "abc" {
		t.Fatalf("folder:abc -> %s %s %v", kind, id, ok)
	}
	kind, id, ok = parseCatalogSel(" item:xyz-1 ")
	if !ok || kind != "item" || id != "xyz-1" {
		t.Fatalf("item trim -> %s %s %v", kind, id, ok)
	}
	if _, _, ok := parseCatalogSel("folder:"); ok {
		t.Fatal("empty id accepted")
	}
	if _, _, ok := parseCatalogSel("folder"); ok {
		t.Fatal("missing colon accepted")
	}
	if _, _, ok := parseCatalogSel("vpn:abc"); ok {
		t.Fatal("unknown kind accepted")
	}
}

func TestWithQuery(t *testing.T) {
	got := withQuery("/folders/a", "ok", "deleted 1")
	if got != "/folders/a?ok=deleted+1" {
		t.Fatalf("got %s", got)
	}
	got = withQuery("/folders/a?edit=1", "ok", "x")
	if got != "/folders/a?edit=1&ok=x" && got != "/folders/a?ok=x&edit=1" {
		t.Fatalf("got %s", got)
	}
}

func TestCatalogIDAfter(t *testing.T) {
	if got := catalogIDAfter("/folders/abc", "/folders/"); got != "abc" {
		t.Fatalf("got %s", got)
	}
	if got := catalogIDAfter("/vault/folders/abc", "/folders/"); got != "abc" {
		t.Fatalf("vault folder %s", got)
	}
	if got := catalogIDAfter(catalogPathOnly("/items/xyz?x=1"), "/items/"); got != "xyz" {
		t.Fatalf("item %s", got)
	}
}

func TestFirstExistingFolderPath(t *testing.T) {
	h := &Handlers{store: missingFolderStore{alive: map[string]struct{}{"root": {}}}}
	got := h.firstExistingFolderPath(context.Background(), []string{"gone", "root"}, "/folders/gone")
	if got != "/folders/root" {
		t.Fatalf("got %s", got)
	}
	got = h.firstExistingFolderPath(context.Background(), []string{"gone"}, "/vault/folders/gone")
	if got != "/vault" {
		t.Fatalf("private fallback %s", got)
	}
	got = h.firstExistingFolderPath(context.Background(), []string{"root"}, "/folders/root")
	if got != "/folders/root" {
		t.Fatalf("keep live path %s", got)
	}
}

func TestCatalogDeleteSelectAllRedirectsToParent(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "del.db"))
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
	kundenID := "kunden-folder"
	if err := st.CreateFolder(context.Background(), &models.Folder{
		ID: kundenID, OrgID: orgs[0].ID, ParentID: &rootID, Name: "Kunden",
		IconKind: models.IconKindLucide, IconRef: "folder", VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "item-kunden", OrgID: orgs[0].ID, FolderID: kundenID, Name: "DC",
		Type: models.ItemTypeRDP, Settings: []byte(`{}`), VPNMode: models.VPNModeInherit,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	h := &Handlers{store: st}
	form := url.Values{}
	form.Set("return", "/folders/"+kundenID)
	form.Add("sel", "folder:"+rootID)
	form.Add("sel", "folder:"+kundenID)
	form.Add("sel", "item:item-kunden")
	req := httptest.NewRequest(http.MethodPost, "/catalog/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), claimsKey{}, &auth.Claims{UserID: user.ID, IsAdmin: true}))
	rec := httptest.NewRecorder()
	h.CatalogDelete(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/folders/"+rootID) {
		t.Fatalf("redirect %s want surviving Connections /folders/%s", loc, rootID)
	}
	if _, err := st.GetFolder(context.Background(), kundenID); err == nil {
		t.Fatal("kunden folder still present")
	}
	if _, err := st.GetFolder(context.Background(), rootID); err != nil {
		t.Fatal("Connections root was deleted")
	}
}

type missingFolderStore struct {
	store.Store
	alive map[string]struct{}
}

func (m missingFolderStore) GetFolder(_ context.Context, id string) (*models.Folder, error) {
	if _, ok := m.alive[id]; ok {
		return &models.Folder{ID: id, Name: "x"}, nil
	}
	return nil, sql.ErrNoRows
}
