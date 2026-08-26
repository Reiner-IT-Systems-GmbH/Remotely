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

func TestNestUnderPrivateAbsorbsConnections(t *testing.T) {
	parent := models.Folder{ID: "priv-root", Name: "Private"}
	plan := Plan{
		Folders: []models.Folder{
			{ID: "dup", Name: "Connections"},
			{ID: "kunden", Name: "Kunden", ParentID: connect.OptionalID("dup")},
		},
		Items: []models.Item{{ID: "dc", Name: "DC", FolderID: "dup"}},
	}
	NestUnder(&plan, parent)
	if len(plan.Folders) != 1 || plan.Folders[0].ID != "kunden" {
		t.Fatalf("folders %+v", plan.Folders)
	}
	if plan.Folders[0].ParentID == nil || *plan.Folders[0].ParentID != parent.ID {
		t.Fatalf("kunden parent %+v", plan.Folders[0].ParentID)
	}
	if plan.Items[0].FolderID != parent.ID {
		t.Fatalf("item folder %s", plan.Items[0].FolderID)
	}
}

func TestStampOwnerAndRekey(t *testing.T) {
	uid := "user-1"
	plan := Plan{
		Folders: []models.Folder{{ID: "f1", Name: "Kunden"}},
		Items:   []models.Item{{ID: "i1", Name: "DC", FolderID: "f1"}},
	}
	RekeyPlan(&plan)
	if plan.Folders[0].ID == "f1" || plan.Items[0].ID == "i1" {
		t.Fatal("expected new ids")
	}
	if plan.Items[0].FolderID != plan.Folders[0].ID {
		t.Fatalf("item folder remap %s vs %s", plan.Items[0].FolderID, plan.Folders[0].ID)
	}
	StampOwner(&plan, uid)
	if plan.Folders[0].OwnerUserID == nil || *plan.Folders[0].OwnerUserID != uid {
		t.Fatal("folder owner")
	}
	if plan.Items[0].OwnerUserID == nil || *plan.Items[0].OwnerUserID != uid {
		t.Fatal("item owner")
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
