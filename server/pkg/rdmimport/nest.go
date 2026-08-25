package rdmimport

import (
	"strings"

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
		if isRoot(f) && strings.EqualFold(f.Name, parent.Name) {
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

func FindConnectionsRoot(folders []models.Folder) *models.Folder {
	for i := range folders {
		f := folders[i]
		if isRoot(f) && strings.EqualFold(f.Name, "Connections") {
			return &folders[i]
		}
	}
	return nil
}
