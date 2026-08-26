package store

import (
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestOrderFoldersParentsFirst(t *testing.T) {
	root := "root"
	child := "child"
	folders := []models.Folder{
		{ID: "leaf", ParentID: &child, Name: "leaf"},
		{ID: child, ParentID: &root, Name: "child"},
		{ID: root, Name: "root"},
	}
	got := OrderFolders(folders)
	if len(got) != 3 || got[0].ID != root || got[1].ID != child || got[2].ID != "leaf" {
		t.Fatalf("order: %+v", got)
	}
}
