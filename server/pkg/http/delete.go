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

func (h *Handlers) logAudit(ctx context.Context, actorID, action, target, details, deviceID string) {
	if h == nil || h.audit == nil {
		return
	}
	_ = h.audit.Log(ctx, actorID, action, target, details, deviceID)
}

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
	ancestors := h.returnAncestors(r.Context(), returnTo)
	n := 0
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
			if err := h.deleteFolder(r.Context(), folder); err != nil {
				http.Redirect(w, r, withQuery(returnTo, "error", err.Error()), http.StatusSeeOther)
				return
			}
			h.logAudit(r.Context(), claims.UserID, "folder.delete", folder.ID, folder.Name, h.device())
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
			if err := h.deleteItem(r.Context(), item); err != nil {
				http.Redirect(w, r, withQuery(returnTo, "error", err.Error()), http.StatusSeeOther)
				return
			}
			h.logAudit(r.Context(), claims.UserID, "item.delete", item.ID, item.Name, h.device())
			n++
		}
	}
	returnTo = h.firstExistingFolderPath(r.Context(), ancestors, returnTo)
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

func catalogPathOnly(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		if i := strings.Index(raw, "?"); i >= 0 {
			return raw[:i]
		}
		return raw
	}
	return u.Path
}

func catalogIDAfter(path, marker string) string {
	i := strings.LastIndex(path, marker)
	if i < 0 {
		return ""
	}
	id := strings.Trim(path[i+len(marker):], "/")
	if j := strings.Index(id, "/"); j >= 0 {
		id = id[:j]
	}
	return id
}

func isVaultReturn(returnTo string) bool {
	p := catalogPathOnly(returnTo)
	return p == "/vault" || strings.HasPrefix(p, "/vault/")
}

func (h *Handlers) folderAncestorIDs(ctx context.Context, id string) []string {
	var out []string
	seen := map[string]struct{}{}
	for id != "" {
		if _, ok := seen[id]; ok {
			break
		}
		seen[id] = struct{}{}
		folder, err := h.store.GetFolder(ctx, id)
		if err != nil {
			break
		}
		out = append(out, folder.ID)
		if folder.ParentID == nil || *folder.ParentID == "" {
			break
		}
		id = *folder.ParentID
	}
	return out
}

func (h *Handlers) returnAncestors(ctx context.Context, returnTo string) []string {
	path := catalogPathOnly(returnTo)
	if id := catalogIDAfter(path, "/folders/"); id != "" {
		return h.folderAncestorIDs(ctx, id)
	}
	if id := catalogIDAfter(path, "/items/"); id != "" {
		item, err := h.store.GetItem(ctx, id)
		if err != nil {
			return nil
		}
		return h.folderAncestorIDs(ctx, item.FolderID)
	}
	return nil
}

func (h *Handlers) deleteReturnMissing(ctx context.Context, returnTo string) bool {
	path := catalogPathOnly(returnTo)
	if id := catalogIDAfter(path, "/folders/"); id != "" {
		_, err := h.store.GetFolder(ctx, id)
		return err != nil
	}
	if id := catalogIDAfter(path, "/items/"); id != "" {
		_, err := h.store.GetItem(ctx, id)
		return err != nil
	}
	return false
}

func (h *Handlers) firstExistingFolderPath(ctx context.Context, ancestors []string, returnTo string) string {
	private := isVaultReturn(returnTo)
	home := "/"
	if private {
		home = "/vault"
	}
	if !h.deleteReturnMissing(ctx, returnTo) {
		return returnTo
	}
	prefix := ""
	if private {
		prefix = "/vault"
	}
	for _, id := range ancestors {
		if _, err := h.store.GetFolder(ctx, id); err == nil {
			return prefix + "/folders/" + id
		}
	}
	return home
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
			Payload: models.NormalizeRawJSON(nil), CreatedAt: time.Now().UTC(),
		})
	}
	return h.store.DeleteFolderTree(ctx, folder.ID)
}

func (h *Handlers) deleteItem(ctx context.Context, item *models.Item) error {
	if h.caps().Offline {
		_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
			ID: uuid.NewString(), ItemID: item.ID, Operation: "delete",
			Payload: models.NormalizeRawJSON(nil), CreatedAt: time.Now().UTC(),
		})
	}
	return h.store.DeleteItem(ctx, item.ID)
}
