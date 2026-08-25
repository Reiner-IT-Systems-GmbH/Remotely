package rdmimport

import (
	"context"
	"database/sql"
	"errors"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
)

type Result struct {
	Stats          Stats `json:"stats"`
	CreatedFolders int   `json:"created_folders"`
	UpdatedFolders int   `json:"updated_folders"`
	CreatedItems   int   `json:"created_items"`
	UpdatedItems   int   `json:"updated_items"`
}

func Apply(ctx context.Context, st store.Store, orgID string, plan Plan) (Result, error) {
	res := Result{Stats: plan.Stats}
	for i := range plan.Folders {
		n, err := upsertFolder(ctx, st, &plan.Folders[i])
		if err != nil {
			return res, err
		}
		if n == "create" {
			res.CreatedFolders++
		} else {
			res.UpdatedFolders++
		}
	}
	if err := copyRootACL(ctx, st, orgID, plan.Folders); err != nil {
		res.Stats.Warnings = append(res.Stats.Warnings, "acl: "+err.Error())
	}
	for i := range plan.Items {
		n, err := upsertItem(ctx, st, &plan.Items[i])
		if err != nil {
			return res, err
		}
		if n == "create" {
			res.CreatedItems++
		} else {
			res.UpdatedItems++
		}
	}
	return res, nil
}

func upsertFolder(ctx context.Context, st store.Store, f *models.Folder) (string, error) {
	existing, err := st.GetFolder(ctx, f.ID)
	if isMissing(err) {
		if err := st.CreateFolder(ctx, f); err != nil {
			return "", err
		}
		return "create", nil
	}
	if err != nil {
		return "", err
	}
	f.RowVersion = existing.RowVersion
	f.CreatedAt = existing.CreatedAt
	if err := st.UpdateFolder(ctx, f); err != nil {
		return "", err
	}
	return "update", nil
}

func upsertItem(ctx context.Context, st store.Store, it *models.Item) (string, error) {
	existing, err := st.GetItem(ctx, it.ID)
	if isMissing(err) {
		if err := st.CreateItem(ctx, it); err != nil {
			return "", err
		}
		return "create", nil
	}
	if err != nil {
		return "", err
	}
	it.RowVersion = existing.RowVersion
	it.CreatedAt = existing.CreatedAt
	if err := st.UpdateItem(ctx, it); err != nil {
		return "", err
	}
	return "update", nil
}

func isMissing(err error) bool {
	return err != nil && errors.Is(err, sql.ErrNoRows)
}

func copyRootACL(ctx context.Context, st store.Store, orgID string, folders []models.Folder) error {
	existing, err := st.ListFolders(ctx, orgID)
	if err != nil {
		return err
	}
	var template []models.FolderACL
	for _, f := range existing {
		acls, err := st.GetFolderACL(ctx, f.ID)
		if err != nil || len(acls) == 0 {
			continue
		}
		template = acls
		break
	}
	if len(template) == 0 {
		return nil
	}
	for _, f := range folders {
		if f.ParentID != nil {
			continue
		}
		have, _ := st.GetFolderACL(ctx, f.ID)
		if len(have) > 0 {
			continue
		}
		for _, acl := range template {
			acl.FolderID = f.ID
			if err := st.SetFolderACL(ctx, acl); err != nil {
				return err
			}
		}
	}
	return nil
}
