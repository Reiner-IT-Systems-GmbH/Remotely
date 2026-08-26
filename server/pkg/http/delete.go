package http

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/models"
)

func (h *Handlers) CatalogDelete(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	returnTo := strings.TrimSpace(r.FormValue("return"))
	if returnTo == "" {
		returnTo = r.Referer()
	}
	if returnTo == "" {
		returnTo = "/"
	}
	sels := r.Form["sel"]
	if len(sels) == 0 {
		http.Redirect(w, r, returnTo, http.StatusSeeOther)
		return
	}
	deletedCurrent := false
	n := 0
	var lastParent string
	for _, sel := range sels {
		kind, id, ok := parseCatalogSel(sel)
		if !ok {
			continue
		}
		switch kind {
		case "folder":
			folder, err := h.store.GetFolder(r.Context(), id)
			if err != nil {
				continue
			}
			if err := h.authorizeCatalogFolder(r, folder); err != nil {
				http.Error(w, err.Error(), 403)
				return
			}
			if isCatalogRootFolder(folder) {
				continue
			}
			if strings.Contains(returnTo, "/folders/"+id) {
				deletedCurrent = true
				if folder.ParentID != nil {
					lastParent = *folder.ParentID
				}
			}
			if err := h.deleteFolder(r.Context(), folder); err != nil {
				http.Redirect(w, r, withQuery(returnTo, "error", err.Error()), http.StatusSeeOther)
				return
			}
			_ = h.audit.Log(r.Context(), claims.UserID, "folder.delete", folder.ID, folder.Name, h.device())
			n++
		case "item":
			item, err := h.store.GetItem(r.Context(), id)
			if err != nil {
				continue
			}
			if err := h.authorizeCatalogItem(r, item); err != nil {
				http.Error(w, err.Error(), 403)
				return
			}
			if strings.Contains(returnTo, "/items/"+id) {
				deletedCurrent = true
				lastParent = item.FolderID
			}
			if err := h.deleteItem(r.Context(), item); err != nil {
				http.Redirect(w, r, withQuery(returnTo, "error", err.Error()), http.StatusSeeOther)
				return
			}
			_ = h.audit.Log(r.Context(), claims.UserID, "item.delete", item.ID, item.Name, h.device())
			n++
		}
	}
	if deletedCurrent && lastParent != "" {
		prefix := ""
		if strings.Contains(returnTo, "/vault/") || strings.HasPrefix(returnTo, "/vault") {
			prefix = "/vault"
		}
		returnTo = prefix + "/folders/" + lastParent
	}
	if n == 0 {
		http.Redirect(w, r, withQuery(returnTo, "error", "nothing deleted"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, withQuery(returnTo, "ok", fmt.Sprintf("deleted %d", n)), http.StatusSeeOther)
}

func parseCatalogSel(sel string) (kind, id string, ok bool) {
	sel = strings.TrimSpace(sel)
	kind, id, found := strings.Cut(sel, ":")
	if !found || id == "" {
		return "", "", false
	}
	switch kind {
	case "folder", "item":
		return kind, id, true
	default:
		return "", "", false
	}
}

func withQuery(raw, key, val string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" && !strings.HasPrefix(raw, "/") {
		sep := "?"
		if strings.Contains(raw, "?") {
			sep = "&"
		}
		return raw + sep + url.Values{key: {val}}.Encode()
	}
	q := u.Query()
	q.Set(key, val)
	u.RawQuery = q.Encode()
	if u.Host == "" && u.Scheme == "" {
		return u.RequestURI()
	}
	return u.String()
}

func (h *Handlers) authorizeCatalogFolder(r *http.Request, folder *models.Folder) error {
	claims := claimsFrom(r.Context())
	if folderIsPrivate(folder) {
		if claims == nil || folder.OwnerUserID == nil || *folder.OwnerUserID != claims.UserID {
			return fmt.Errorf("forbidden")
		}
		return nil
	}
	if h.caps().Desktop || h.caps().Offline || claims.IsAdmin {
		return nil
	}
	groupIDs, _ := h.store.ListUserGroupIDs(r.Context(), claims.UserID, folder.OrgID)
	if _, err := h.store.EffectiveRole(r.Context(), folder.ID, groupIDs); err != nil {
		return fmt.Errorf("forbidden")
	}
	return nil
}

func (h *Handlers) authorizeCatalogItem(r *http.Request, item *models.Item) error {
	folder, err := h.store.GetFolder(r.Context(), item.FolderID)
	if err != nil {
		return fmt.Errorf("forbidden")
	}
	return h.authorizeCatalogFolder(r, folder)
}

func (h *Handlers) deleteFolder(ctx context.Context, folder *models.Folder) error {
	if h.caps().Offline {
		_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
			ID: uuid.NewString(), ItemID: folder.ID, Operation: "folder.delete",
			CreatedAt: time.Now().UTC(),
		})
	}
	return h.store.DeleteFolderTree(ctx, folder.ID)
}

func (h *Handlers) deleteItem(ctx context.Context, item *models.Item) error {
	if h.caps().Offline {
		_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
			ID: uuid.NewString(), ItemID: item.ID, Operation: "delete",
			CreatedAt: time.Now().UTC(),
		})
	}
	return h.store.DeleteItem(ctx, item.ID)
}
