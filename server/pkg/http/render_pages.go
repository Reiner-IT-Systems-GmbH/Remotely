package http

import (
	"net/http"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/vault"
	"github.com/rhw/remotely/server/web/templates"
)

func (h *Handlers) renderFolderPage(w http.ResponseWriter, r *http.Request, folder *models.Folder, nav, routePrefix string) {
	claims := claimsFrom(r.Context())
	var folders []models.Folder
	var orgItems []models.Item
	private := routePrefix == "/vault"
	if private && claims != nil {
		folders, _ = h.store.ListPrivateFolders(r.Context(), folder.OrgID, claims.UserID)
		orgItems, _ = h.store.ListPrivateItemsByUser(r.Context(), folder.OrgID, claims.UserID)
	} else {
		folders, _ = h.store.ListFolders(r.Context(), folder.OrgID)
		orgItems, _ = h.store.ListItemsByOrg(r.Context(), folder.OrgID)
	}
	folders = foldersInScope(folders, private)
	orgItems = itemsInScope(orgItems, private)
	items, _ := h.store.ListItems(r.Context(), folder.ID)
	items = itemsInScope(items, private)
	page := folderPage(folder, folders, items, orgItems, h.caps(), routePrefix)
	page.Edit = r.URL.Query().Get("edit") == "1"
	page.Error = r.URL.Query().Get("error")
	page.Notice = r.URL.Query().Get("ok")
	title := folder.Name
	if isCatalogRootFolder(folder) {
		title = ""
	}
	h.renderShell(r, title, nav, templates.RenderToString(templates.FolderContent(page)), folder.ID, "").Render(r.Context(), w)
}

func (h *Handlers) renderItemPage(w http.ResponseWriter, r *http.Request, item *models.Item, nav, routePrefix string) {
	claims := claimsFrom(r.Context())
	var folders []models.Folder
	var orgItems []models.Item
	private := routePrefix == "/vault"
	if private && claims != nil {
		folders, _ = h.store.ListPrivateFolders(r.Context(), item.OrgID, claims.UserID)
		orgItems, _ = h.store.ListPrivateItemsByUser(r.Context(), item.OrgID, claims.UserID)
	} else {
		folders, _ = h.store.ListFolders(r.Context(), item.OrgID)
		orgItems, _ = h.store.ListItemsByOrg(r.Context(), item.OrgID)
	}
	folders = foldersInScope(folders, private)
	orgItems = itemsInScope(orgItems, private)
	page := itemPage(item, folders, orgItems, h.caps(), routePrefix)
	page.Error = r.URL.Query().Get("error")
	page.Notice = r.URL.Query().Get("ok")
	page.Edit = r.URL.Query().Get("edit") == "1"
	page.PromptOpen = r.URL.Query().Get("prompt") == "1"
	page.PromptUser = r.URL.Query().Get("user")
	page.Audit = h.auditRowsForItem(r.Context(), item)
	if h.vaultRemote != nil && h.vaultRemote.EnsureUnlocked != nil {
		h.vaultRemote.EnsureUnlocked(r.Context())
	}
	if page.CredMode == vault.CredModeLinked && h.vault != nil && h.vault.Unlocked() && item.CredentialCipherID != nil {
		if hit := h.vault.HitByID(*item.CredentialCipherID); hit != nil {
			page.VaultSearch = hit.Name
			page.CredSource = hit.Source
		}
	}
	if item.Type == models.ItemTypeSync && page.VaultURL == "" {
		page.VaultURL = h.activeVaultURL()
	}
	if item.Type == models.ItemTypeSync && page.SyncEmail == "" && claims != nil {
		page.SyncEmail = claims.Email
	}
	h.renderShell(r, item.Name, nav, templates.RenderToString(templates.ItemDetail(page)), item.FolderID, item.ID).Render(r.Context(), w)
}
