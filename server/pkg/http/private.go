package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
)

func folderIsPrivate(f *models.Folder) bool {
	return f.OwnerUserID != nil && *f.OwnerUserID != ""
}

func itemIsPrivate(it *models.Item) bool {
	return it.OwnerUserID != nil && *it.OwnerUserID != ""
}

func (h *Handlers) ensurePrivateRoot(ctx context.Context, userID string) (*models.Folder, error) {
	orgs, err := h.store.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		return nil, fmt.Errorf("no organization configured")
	}
	orgID := orgs[0].ID
	folders, err := h.store.ListPrivateFolders(ctx, orgID, userID)
	if err != nil {
		return nil, err
	}
	for i := range folders {
		f := folders[i]
		if f.ParentID == nil || *f.ParentID == "" {
			return &folders[i], nil
		}
	}
	now := time.Now().UTC()
	root := &models.Folder{
		ID: uuid.NewString(), OrgID: orgID, OwnerUserID: &userID,
		Name: "Private", IconKind: models.IconKindLucide, IconRef: "lock",
		VPNMode: models.VPNModeInherit, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := h.store.CreateFolder(ctx, root); err != nil {
		return nil, err
	}
	return root, nil
}

func (h *Handlers) PrivateVaultRoot(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	root, err := h.ensurePrivateRoot(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	http.Redirect(w, r, "/vault/folders/"+root.ID, http.StatusSeeOther)
}

func (h *Handlers) PrivateFolderView(w http.ResponseWriter, r *http.Request) {
	folderID := chi.URLParam(r, "folderID")
	folder, err := h.store.GetFolder(r.Context(), folderID)
	if err != nil || !folderIsPrivate(folder) {
		http.NotFound(w, r)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil || folder.OwnerUserID == nil || *folder.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	h.renderFolderPage(w, r, folder, "vault", "/vault")
}

func (h *Handlers) PrivateCreateFolder(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	parentID := r.FormValue("parent_id")
	if parentID != "" {
		parent, err := h.store.GetFolder(r.Context(), parentID)
		if err != nil || !folderIsPrivate(parent) || parent.OwnerUserID == nil || *parent.OwnerUserID != claims.UserID {
			http.Error(w, "forbidden", 403)
			return
		}
	}
	now := time.Now().UTC()
	uid := claims.UserID
	f := &models.Folder{
		ID: uuid.NewString(), OrgID: r.FormValue("org_id"), OwnerUserID: &uid,
		Name: strings.TrimSpace(r.FormValue("name")), IconKind: models.IconKindLucide, IconRef: "folder",
		VPNMode: connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit),
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if f.Name == "" {
		http.Error(w, "name required", 400)
		return
	}
	if parentID != "" {
		f.ParentID = &parentID
	}
	if f.VPNMode == models.VPNModeSpecific {
		f.VPNItemID = connect.OptionalID(r.FormValue("vpn_item_id"))
	}
	if err := h.store.CreateFolder(r.Context(), f); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	_ = h.audit.Log(r.Context(), claims.UserID, "folder.create.private", f.ID, f.Name, "")
	http.Redirect(w, r, "/vault/folders/"+f.ID, http.StatusSeeOther)
}

func (h *Handlers) PrivateUpdateFolder(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	folderID := chi.URLParam(r, "folderID")
	folder, err := h.store.GetFolder(r.Context(), folderID)
	if err != nil || !folderIsPrivate(folder) {
		http.NotFound(w, r)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil || folder.OwnerUserID == nil || *folder.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	if name := strings.TrimSpace(r.FormValue("name")); name != "" {
		folder.Name = name
	}
	folder.VPNMode = connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit)
	folder.VPNItemID = nil
	if folder.VPNMode == models.VPNModeSpecific {
		folder.VPNItemID = connect.OptionalID(r.FormValue("vpn_item_id"))
	}
	if v := r.FormValue("row_version"); v != "" {
		folder.RowVersion, _ = strconv.ParseInt(v, 10, 64)
	}
	if err := h.store.UpdateFolder(r.Context(), folder); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	_ = h.audit.Log(r.Context(), claims.UserID, "folder.update.private", folder.ID, folder.Name, "")
	http.Redirect(w, r, "/vault/folders/"+folder.ID, http.StatusSeeOther)
}

func (h *Handlers) PrivateItemView(w http.ResponseWriter, r *http.Request) {
	itemID := chi.URLParam(r, "itemID")
	item, err := h.store.GetItem(r.Context(), itemID)
	if err != nil || !itemIsPrivate(item) {
		http.NotFound(w, r)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil || item.OwnerUserID == nil || *item.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	h.renderItemPage(w, r, item, "vault", "/vault")
}

func (h *Handlers) PrivateCreateItem(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", 401)
		return
	}
	folderID := r.FormValue("folder_id")
	folder, err := h.store.GetFolder(r.Context(), folderID)
	if err != nil || !folderIsPrivate(folder) || folder.OwnerUserID == nil || *folder.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	now := time.Now().UTC()
	item := itemFromForm(r)
	uid := claims.UserID
	item.OwnerUserID = &uid
	item.ID = uuid.NewString()
	item.RowVersion = 1
	item.UpdatedAt = now
	item.CreatedAt = now
	if h.caps().Offline {
		entry := &models.ItemOutboxEntry{
			ID: uuid.NewString(), ItemID: item.ID, Operation: "create",
			Payload: mustJSON(item), CreatedAt: now,
		}
		_ = h.store.EnqueueItemOutbox(r.Context(), entry)
	} else if err := h.store.CreateItem(r.Context(), item); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	_ = h.audit.Log(r.Context(), claims.UserID, "item.create.private", item.ID, item.Name, "")
	http.Redirect(w, r, "/vault/folders/"+item.FolderID, http.StatusSeeOther)
}

func (h *Handlers) PrivateUpdateItem(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	itemID := chi.URLParam(r, "itemID")
	existing, err := h.store.GetItem(r.Context(), itemID)
	if err != nil || !itemIsPrivate(existing) {
		http.NotFound(w, r)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil || existing.OwnerUserID == nil || *existing.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	next := itemFromForm(r)
	next.ID = existing.ID
	next.OrgID = existing.OrgID
	next.OwnerUserID = existing.OwnerUserID
	next.FolderID = existing.FolderID
	next.CreatedAt = existing.CreatedAt
	if existing.Type == models.ItemTypeVPN && next.Type == models.ItemTypeVPN {
		next.Settings = mergeVPNSecrets(existing.Settings, next.Settings)
	}
	if (existing.Type == models.ItemTypeCredential || existing.Type == models.ItemTypeSync) && string(next.Settings) == "{}" {
		next.Type = existing.Type
		next.Settings = existing.Settings
		next.VPNMode = existing.VPNMode
	}
	if v := r.FormValue("row_version"); v != "" {
		next.RowVersion, _ = strconv.ParseInt(v, 10, 64)
	} else {
		next.RowVersion = existing.RowVersion
	}
	if err := h.store.UpdateItem(r.Context(), next); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	_ = h.audit.Log(r.Context(), claims.UserID, "item.update.private", next.ID, next.Name, "")
	http.Redirect(w, r, "/vault/items/"+next.ID, http.StatusSeeOther)
}

func (h *Handlers) PrivateItemBitwardenSync(w http.ResponseWriter, r *http.Request) {
	itemID := chi.URLParam(r, "itemID")
	item, err := h.store.GetItem(r.Context(), itemID)
	if err != nil || item.Type != models.ItemTypeSync || !itemIsPrivate(item) {
		http.NotFound(w, r)
		return
	}
	claims := claimsFrom(r.Context())
	if claims == nil || item.OwnerUserID == nil || *item.OwnerUserID != claims.UserID {
		http.Error(w, "forbidden", 403)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var settings map[string]interface{}
	_ = json.Unmarshal(item.Settings, &settings)
	urlVal, _ := settings["vault_url"].(string)
	email, _ := settings["email"].(string)
	if v := strings.TrimSpace(r.FormValue("url")); v != "" {
		urlVal = v
	}
	if v := strings.TrimSpace(r.FormValue("email")); v != "" {
		email = v
	}
	r.Form.Set("url", urlVal)
	r.Form.Set("email", email)
	r.Form.Set("return", "/vault/items/"+itemID)
	r.Form.Set("item_id", itemID)
	h.VaultBitwardenSync(w, r)
}
