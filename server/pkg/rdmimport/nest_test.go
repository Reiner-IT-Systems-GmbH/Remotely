package rdmimport

import (
	"testing"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
)

func TestNestUnderConnections(t *testing.T) {
	parent := models.Folder{ID: "conn-root", Name: "Connections"}
	childID := "kunden"
	plan := Plan{
		Folders: []models.Folder{
			{ID: "dup", Name: "Connections"},
			{ID: childID, Name: "Kunden"},
			{ID: "avb", Name: "#10091 AVB", ParentID: connect.OptionalID("dup")},
		},
		Items: []models.Item{
			{ID: "dc", Name: "DC", FolderID: "avb"},
			{ID: "orphan", Name: "Old", FolderID: "dup"},
		},
	}
	NestUnder(&plan, parent)
	if len(plan.Folders) != 2 {
		t.Fatalf("folders %d", len(plan.Folders))
	}
	var kunden, avb models.Folder
	for _, f := range plan.Folders {
		switch f.ID {
		case childID:
			kunden = f
		case "avb":
			avb = f
		}
	}
	if kunden.ParentID == nil || *kunden.ParentID != parent.ID {
		t.Fatalf("kunden parent %+v", kunden.ParentID)
	}
	if avb.ParentID == nil || *avb.ParentID != parent.ID {
		t.Fatalf("merged child should hang off Connections, got %+v", avb.ParentID)
	}
	for _, it := range plan.Items {
		if it.ID == "orphan" && it.FolderID != parent.ID {
			t.Fatalf("item remap %s", it.FolderID)
		}
	}
}

func TestFindConnectionsRoot(t *testing.T) {
	folders := []models.Folder{
		{ID: "a", Name: "Kunden"},
		{ID: "b", Name: "Connections"},
	}
	got := FindConnectionsRoot(folders)
	if got == nil || got.ID != "b" {
		t.Fatalf("%+v", got)
	}
}
