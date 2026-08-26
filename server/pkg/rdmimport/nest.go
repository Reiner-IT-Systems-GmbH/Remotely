package rdmimport

import (
	"strings"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/models"
)

// NestUnder moves plan roots under parent. A root with the same name as parent
// is merged (children and items retargeted) so the catalog has one Connections tree.
func NestUnder(plan *Plan, parent models.Folder) {
	if plan == nil || parent.ID == "" {
		return
	}
	remap := map[string]string{}
	kept := make([]models.Folder, 0, len(plan.Folders))
	for i := range plan.Folders {
		f := plan.Folders[i]
		if isRoot(f) && mergeImportRoot(f.Name, parent.Name) {
			remap[f.ID] = parent.ID
			continue
		}
		if isRoot(f) {
			id := parent.ID
			f.ParentID = &id
		}
		kept = append(kept, f)
	}
	for i := range kept {
		if kept[i].ParentID != nil {
			if next, ok := remap[*kept[i].ParentID]; ok {
				kept[i].ParentID = &next
			}
		}
	}
	plan.Folders = kept
	for i := range plan.Items {
		if next, ok := remap[plan.Items[i].FolderID]; ok {
			plan.Items[i].FolderID = next
		}
	}
}

func isRoot(f models.Folder) bool {
	return f.ParentID == nil || *f.ParentID == ""
}

func mergeImportRoot(folderName, parentName string) bool {
	if strings.EqualFold(folderName, parentName) {
		return true
	}
	return strings.EqualFold(parentName, "Private") && strings.EqualFold(folderName, "Connections")
}

func StampOwner(plan *Plan, userID string) {
	if plan == nil || strings.TrimSpace(userID) == "" {
		return
	}
	uid := userID
	for i := range plan.Folders {
		plan.Folders[i].OwnerUserID = &uid
	}
	for i := range plan.Items {
		plan.Items[i].OwnerUserID = &uid
	}
}

// RekeyPlan assigns new IDs so a Shared import can be copied into Private
// without colliding with the original folder/item IDs.
func RekeyPlan(plan *Plan) {
	if plan == nil {
		return
	}
	remap := map[string]string{}
	for i := range plan.Folders {
		old := plan.Folders[i].ID
		next := uuid.NewString()
		remap[old] = next
		plan.Folders[i].ID = next
	}
	for i := range plan.Folders {
		if plan.Folders[i].ParentID != nil {
			if next, ok := remap[*plan.Folders[i].ParentID]; ok {
				id := next
				plan.Folders[i].ParentID = &id
			}
		}
	}
	for i := range plan.Items {
		if next, ok := remap[plan.Items[i].FolderID]; ok {
			plan.Items[i].FolderID = next
		}
		plan.Items[i].ID = uuid.NewString()
	}
}

func FindConnectionsRoot(folders []models.Folder) *models.Folder {
	for i := range folders {
		f := folders[i]
		if isRoot(f) && strings.EqualFold(f.Name, "Connections") {
			return &folders[i]
		}
	}
	return nil
}
