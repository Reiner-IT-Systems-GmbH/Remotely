package http

import (
	"testing"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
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
	tree := catalogTree(folders, items, child, "dc")
	if len(tree) != 1 || tree[0].Name != "Connections" {
		t.Fatalf("roots %+v", tree)
	}
	if len(tree[0].Children) != 1 || tree[0].Children[0].Name != "Kunden" {
		t.Fatalf("child folder %+v", tree[0].Children)
	}
	kids := tree[0].Children[0].Children
	if len(kids) != 2 {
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
