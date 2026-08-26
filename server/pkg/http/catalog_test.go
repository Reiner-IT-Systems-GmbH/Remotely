package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/web/templates"
)

func TestCatalogTreeIncludesItems(t *testing.T) {
	root := "root"
	child := "child"
	folders := []models.Folder{
		{ID: root, Name: "Connections"},
		{ID: child, Name: "Kunden", ParentID: connect.OptionalID(root)},
	}
	items := []models.Item{
		{ID: "dc", FolderID: child, Name: "DC", Type: models.ItemTypeRDP},
		{ID: "vpn", FolderID: child, Name: "AVB", Type: models.ItemTypeVPN},
	}
	tree := catalogTree(folders, items, child, "dc", "/folders", "/items")
	if len(tree) != 1 || tree[0].Name != "Kunden" {
		t.Fatalf("unwrapped roots %+v", tree)
	}
	kids := tree[0].Children
	if len(kids) != 1 {
		t.Fatalf("items %d %+v", len(kids), kids)
	}
	var dcFound bool
	for _, n := range kids {
		if n.ID == "dc" {
			dcFound = true
			if n.Kind != "rdp" || !n.Active {
				t.Fatalf("item %+v", n)
			}
		}
	}
	if !dcFound {
		t.Fatal("missing dc")
	}
}

func TestCatalogTreeOmitsVPNItems(t *testing.T) {
	root := "root"
	folders := []models.Folder{{ID: root, Name: "Connections"}}
	items := []models.Item{{ID: "vpn", FolderID: root, Name: "Devolutions", Type: models.ItemTypeVPN}}
	tree := catalogTree(folders, items, root, "vpn", "/folders", "/items")
	if len(tree) != 0 {
		t.Fatalf("VPN entries belong on the folder, not the tree: %+v", tree)
	}
}

func TestCatalogTreePrivateHrefs(t *testing.T) {
	uid := "user-1"
	root := "priv-root"
	folders := []models.Folder{
		{ID: root, Name: "Private", OwnerUserID: &uid},
	}
	items := []models.Item{
		{ID: "ssh1", FolderID: root, Name: "Jump", Type: models.ItemTypeSSH, OwnerUserID: &uid},
	}
	tree := catalogTree(folders, items, root, "", "/vault/folders", "/vault/items")
	if len(tree) != 1 || tree[0].Href != "/vault/items/ssh1" || tree[0].Name != "Jump" {
		t.Fatalf("unwrapped private item %+v", tree)
	}
}

func TestUnwrapCatalogRootAmongSiblings(t *testing.T) {
	root := "c"
	kid := "k"
	other := "o"
	tree := catalogTree([]models.Folder{
		{ID: root, Name: "Connections"},
		{ID: kid, Name: "Kunden", ParentID: connect.OptionalID(root)},
		{ID: other, Name: "Orphan"},
	}, nil, kid, "", "/folders", "/items")
	if len(tree) != 2 {
		t.Fatalf("got %d %+v", len(tree), tree)
	}
	if tree[0].Name != "Kunden" || tree[1].Name != "Orphan" {
		t.Fatalf("expected Kunden, Orphan; got %+v", tree)
	}
	for _, n := range tree {
		if n.Name == "Connections" || n.Name == "Private" {
			t.Fatalf("wrapper still visible: %+v", n)
		}
	}
}

func TestUnwrapLeavesNamedRootsAlone(t *testing.T) {
	tree := catalogTree([]models.Folder{{ID: "k", Name: "Kunden"}}, nil, "k", "", "/folders", "/items")
	if len(tree) != 1 || tree[0].Name != "Kunden" {
		t.Fatalf("%+v", tree)
	}
}

func TestCatalogIsPrivate(t *testing.T) {
	if !catalogIsPrivate("vault") || !catalogIsPrivate("vault-logins") {
		t.Fatal("vault nav should be private")
	}
	for _, nav := range []string{"catalog", "dashboard", "vault-shared", "audit", "datasources", "settings"} {
		if catalogIsPrivate(nav) {
			t.Fatalf("%s should be shared", nav)
		}
	}
}

func TestFoldersAndItemsInScope(t *testing.T) {
	uid := "u1"
	shared := models.Folder{ID: "s", Name: "Connections"}
	priv := models.Folder{ID: "p", Name: "Private", OwnerUserID: &uid}
	got := foldersInScope([]models.Folder{shared, priv}, false)
	if len(got) != 1 || got[0].ID != "s" {
		t.Fatalf("shared folders %+v", got)
	}
	got = foldersInScope([]models.Folder{shared, priv}, true)
	if len(got) != 1 || got[0].ID != "p" {
		t.Fatalf("private folders %+v", got)
	}
	sItem := models.Item{ID: "si", Name: "RDP"}
	pItem := models.Item{ID: "pi", Name: "Mine", OwnerUserID: &uid}
	if items := itemsInScope([]models.Item{sItem, pItem}, false); len(items) != 1 || items[0].ID != "si" {
		t.Fatalf("shared items %+v", items)
	}
	if items := itemsInScope([]models.Item{sItem, pItem}, true); len(items) != 1 || items[0].ID != "pi" {
		t.Fatalf("private items %+v", items)
	}
}

func TestCatalogSearchIsPrivate(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/search", nil)
	if catalogSearchIsPrivate(req) {
		t.Fatal("no referer is shared")
	}
	req.Header.Set("Referer", "http://127.0.0.1:34115/vault/folders/abc")
	if !catalogSearchIsPrivate(req) {
		t.Fatal("vault folder should be private")
	}
	req.Header.Set("Referer", "http://127.0.0.1:34115/vault/shared")
	if catalogSearchIsPrivate(req) {
		t.Fatal("shared vault logins stay on shared catalog")
	}
	req.Header.Set("Referer", "http://127.0.0.1:34115/folders/xyz")
	if catalogSearchIsPrivate(req) {
		t.Fatal("shared folder should be shared")
	}
}

func TestCatalogRootFolderPrivate(t *testing.T) {
	uid := "u1"
	folders := []models.Folder{
		{ID: "p", Name: "Private", OwnerUserID: &uid},
		{ID: "k", Name: "Kunden", ParentID: connect.OptionalID("p"), OwnerUserID: &uid},
	}
	got := catalogRootFolder(folders)
	if got == nil || got.ID != "p" {
		t.Fatalf("%+v", got)
	}
}

func TestCatalogTreePromotesOrphans(t *testing.T) {
	root := "conn"
	missing := "other-pool"
	folders := []models.Folder{
		{ID: root, Name: "Connections"},
		{ID: "kunden", Name: "Kunden", ParentID: connect.OptionalID(missing)},
	}
	items := []models.Item{
		{ID: "dc", FolderID: "kunden", Name: "DC", Type: models.ItemTypeRDP},
		{ID: "loose", FolderID: "gone", Name: "Jump", Type: models.ItemTypeSSH},
	}
	tree := catalogTree(folders, items, "kunden", "", "/folders", "/items")
	var kunden, jump bool
	var walk func([]templates.CatalogNode)
	walk = func(nodes []templates.CatalogNode) {
		for _, n := range nodes {
			if n.ID == "kunden" {
				kunden = true
				if len(n.Children) != 1 || n.Children[0].ID != "dc" {
					t.Fatalf("kunden children %+v", n.Children)
				}
			}
			if n.ID == "loose" {
				jump = true
			}
			walk(n.Children)
		}
	}
	walk(tree)
	if !kunden {
		t.Fatalf("orphan folder missing: %+v", tree)
	}
	if !jump {
		t.Fatalf("loose item missing: %+v", tree)
	}
}

func TestUnwrapKeepsNestedPrivateFolder(t *testing.T) {
	c, p, k := "c", "p", "k"
	tree := catalogTree([]models.Folder{
		{ID: c, Name: "Connections"},
		{ID: p, Name: "Private", ParentID: connect.OptionalID(c)},
		{ID: k, Name: "Kunden", ParentID: connect.OptionalID(p)},
	}, nil, k, "", "/folders", "/items")
	if len(tree) != 1 || tree[0].Name != "Private" {
		t.Fatalf("nested Private should stay visible, got %+v", tree)
	}
	if len(tree[0].Children) != 1 || tree[0].Children[0].Name != "Kunden" {
		t.Fatalf("kunden under Private %+v", tree[0].Children)
	}
}

func TestFirstCatalogFolderPrefersConnections(t *testing.T) {
	folders := []models.Folder{
		{ID: "k", Name: "Kunden"},
		{ID: "c", Name: "Connections"},
	}
	got := firstCatalogFolder(folders)
	if got == nil || got.ID != "c" {
		t.Fatalf("%+v", got)
	}
}
