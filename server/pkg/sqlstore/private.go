package sqlstore

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/models"
)

// PrivateRootID is stable across desktop and connection server so a private
// import can sync without dangling parent/folder foreign keys.
func PrivateRootID(userID string) string {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("remotely:private-root:"+userID)).String()
}

func (s *Store) EnsurePrivateRoot(ctx context.Context, orgID, userID string) (*models.Folder, error) {
	if orgID == "" || userID == "" {
		return nil, errors.New("org and user required for private catalog")
	}
	folders, err := s.ListPrivateFolders(ctx, orgID, userID)
	if err != nil {
		return nil, err
	}
	var roots []models.Folder
	for _, f := range folders {
		if f.ParentID == nil || *f.ParentID == "" {
			roots = append(roots, f)
		}
	}
	canonical := pickPrivateRoot(roots, folders, userID)
	if canonical == nil {
		now := time.Now().UTC()
		root := &models.Folder{
			ID: PrivateRootID(userID), OrgID: orgID, OwnerUserID: &userID,
			Name: "Private", IconKind: models.IconKindLucide, IconRef: "lock",
			VPNMode: models.VPNModeInherit, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
		}
		if err := s.CreateFolder(ctx, root); err != nil {
			return nil, err
		}
		return root, nil
	}
	for i := range roots {
		extra := roots[i]
		if extra.ID == canonical.ID {
			continue
		}
		if err := s.absorbPrivateRoot(ctx, folders, canonical.ID, extra.ID); err != nil {
			return nil, err
		}
	}
	got, err := s.GetFolder(ctx, canonical.ID)
	if err != nil {
		return nil, err
	}
	return got, nil
}

func pickPrivateRoot(roots, all []models.Folder, userID string) *models.Folder {
	if len(roots) == 0 {
		return nil
	}
	want := PrivateRootID(userID)
	for i := range roots {
		if roots[i].ID == want {
			return &roots[i]
		}
	}
	children := map[string]int{}
	for _, f := range all {
		if f.ParentID != nil && *f.ParentID != "" {
			children[*f.ParentID]++
		}
	}
	best := &roots[0]
	bestN := children[best.ID]
	for i := range roots[1:] {
		n := children[roots[i+1].ID]
		if n > bestN {
			best = &roots[i+1]
			bestN = n
		}
	}
	return best
}

func (s *Store) absorbPrivateRoot(ctx context.Context, folders []models.Folder, keepID, extraID string) error {
	pid := keepID
	for i := range folders {
		f := folders[i]
		if f.ParentID != nil && *f.ParentID == extraID {
			f.ParentID = &pid
			if err := s.ReplaceFolder(ctx, &f); err != nil {
				return err
			}
		}
	}
	items, err := s.ListItems(ctx, extraID)
	if err != nil {
		return err
	}
	for i := range items {
		items[i].FolderID = keepID
		if err := s.ReplaceItem(ctx, &items[i]); err != nil {
			return err
		}
	}
	return s.DeleteFolder(ctx, extraID)
}

func (s *Store) folderExists(ctx context.Context, id string) bool {
	if id == "" {
		return false
	}
	_, err := s.GetFolder(ctx, id)
	return err == nil
}
