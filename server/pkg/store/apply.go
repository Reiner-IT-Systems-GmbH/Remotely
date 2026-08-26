package store

import (
	"context"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
)

// ApplySyncDelta writes a server catalog snapshot into a desktop cache store.
// Local rows that are newer than the incoming snapshot, or that still have a
// pending outbox mutation, are kept so a pull cannot clobber unsynced edits.
func ApplySyncDelta(ctx context.Context, st Store, delta *models.SyncDelta) error {
	if delta == nil {
		return nil
	}
	pending, err := pendingOutboxIDs(ctx, st)
	if err != nil {
		return err
	}
	for i := range delta.Organizations {
		org := delta.Organizations[i]
		if err := st.ReplaceOrganization(ctx, &org); err != nil {
			return err
		}
	}
	for i := range delta.Groups {
		g := delta.Groups[i]
		if err := st.ReplaceGroup(ctx, &g); err != nil {
			return err
		}
	}
	for _, folder := range OrderFolders(delta.Folders) {
		f := folder
		if _, queued := pending[f.ID]; queued {
			continue
		}
		if local, err := st.GetFolder(ctx, f.ID); err == nil && catalogRowNewer(local.RowVersion, f.RowVersion, local.UpdatedAt, f.UpdatedAt) {
			continue
		}
		if err := st.ReplaceFolder(ctx, &f); err != nil {
			return err
		}
	}
	for i := range delta.Items {
		item := delta.Items[i]
		if _, queued := pending[item.ID]; queued {
			continue
		}
		if local, err := st.GetItem(ctx, item.ID); err == nil && catalogRowNewer(local.RowVersion, item.RowVersion, local.UpdatedAt, item.UpdatedAt) {
			continue
		}
		if err := st.ReplaceItem(ctx, &item); err != nil {
			return err
		}
	}
	return nil
}

func pendingOutboxIDs(ctx context.Context, st Store) (map[string]struct{}, error) {
	entries, err := st.ListItemOutbox(ctx)
	if err != nil {
		return nil, err
	}
	ids := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		ids[e.ItemID] = struct{}{}
	}
	return ids, nil
}

func catalogRowNewer(localVersion, incomingVersion int64, localUpdated, incomingUpdated time.Time) bool {
	if localVersion > incomingVersion {
		return true
	}
	return localVersion == incomingVersion && localUpdated.After(incomingUpdated)
}

func OrderFolders(in []models.Folder) []models.Folder {
	ids := make(map[string]struct{}, len(in))
	for _, f := range in {
		ids[f.ID] = struct{}{}
	}
	remaining := append([]models.Folder(nil), in...)
	out := make([]models.Folder, 0, len(in))
	placed := make(map[string]struct{})
	for len(remaining) > 0 {
		var next []models.Folder
		progress := false
		for _, f := range remaining {
			ready := f.ParentID == nil
			if !ready {
				_, inDelta := ids[*f.ParentID]
				_, parentPlaced := placed[*f.ParentID]
				ready = !inDelta || parentPlaced
			}
			if ready {
				out = append(out, f)
				placed[f.ID] = struct{}{}
				progress = true
				continue
			}
			next = append(next, f)
		}
		if !progress {
			out = append(out, remaining...)
			break
		}
		remaining = next
	}
	return out
}
