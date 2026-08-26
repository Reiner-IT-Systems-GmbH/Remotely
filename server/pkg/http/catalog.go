package http

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/web/templates"
)

func (h *Handlers) renderShell(r *http.Request, title, activeNav, content string, activeFolder, activeItem string) templates.Component {
	email := ""
	if c := claimsFrom(r.Context()); c != nil {
		email = c.Email
	}
	data := templates.ShellData{
		Title:        title,
		UserEmail:    email,
		Capabilities: h.caps(),
		ActiveNav:    activeNav,
		Content:      content,
		ActiveFolder: activeFolder,
		ActiveItem:   activeItem,
	}
	h.fillSidebar(r.Context(), &data)
	return templates.Shell(data)
}

func catalogIsPrivate(activeNav string) bool {
	switch activeNav {
	case "vault", "vault-logins":
		return true
	default:
		return false
	}
}

func (h *Handlers) fillSidebar(ctx context.Context, data *templates.ShellData) {
	if h.datasources != nil {
		items, active, err := h.datasources.List()
		if err == nil {
			for i := range items {
				items[i].Active = items[i].ID == active
			}
			data.Datasources = items
			data.ActiveDatasource = active
		}
	}
	orgs, err := h.store.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		return
	}
	data.CatalogPrivate = catalogIsPrivate(data.ActiveNav)
	data.CatalogOrgID = orgs[0].ID
	var folders []models.Folder
	var items []models.Item
	folderBase, itemBase := "/folders", "/items"
	if data.CatalogPrivate {
		claims := claimsFrom(ctx)
		if claims == nil {
			return
		}
		_, _ = h.ensurePrivateRoot(ctx, claims.UserID)
		folders, _ = h.store.ListPrivateFolders(ctx, orgs[0].ID, claims.UserID)
		items, _ = h.store.ListPrivateItemsByUser(ctx, orgs[0].ID, claims.UserID)
		folders = foldersInScope(folders, true)
		items = itemsInScope(items, true)
		folderBase, itemBase = "/vault/folders", "/vault/items"
		data.CreatePrefix = "/vault"
	} else {
		folders, _ = h.store.ListFolders(ctx, orgs[0].ID)
		items, _ = h.store.ListItemsByOrg(ctx, orgs[0].ID)
		folders = foldersInScope(folders, false)
		items = itemsInScope(items, false)
	}
	if root := catalogRootFolder(folders); root != nil {
		data.CatalogRootID = root.ID
	}
	data.CreateParentID = data.ActiveFolder
	if data.CreateParentID == "" {
		data.CreateParentID = data.CatalogRootID
	}
	data.Tree = catalogTree(folders, items, data.ActiveFolder, data.ActiveItem, folderBase, itemBase)
	if b, err := json.Marshal(data.Tree); err == nil {
		data.TreeJSON = string(b)
	}
}

func foldersInScope(folders []models.Folder, private bool) []models.Folder {
	out := make([]models.Folder, 0, len(folders))
	for _, f := range folders {
		if folderIsPrivate(&f) == private {
			out = append(out, f)
		}
	}
	return out
}

func itemsInScope(items []models.Item, private bool) []models.Item {
	out := make([]models.Item, 0, len(items))
	for _, it := range items {
		if itemIsPrivate(&it) == private {
			out = append(out, it)
		}
	}
	return out
}

func catalogTree(folders []models.Folder, items []models.Item, activeFolder, activeItem, folderBase, itemBase string) []templates.CatalogNode {
	known := map[string]struct{}{}
	for _, f := range folders {
		known[f.ID] = struct{}{}
	}
	byParent := map[string][]models.Folder{}
	var roots []models.Folder
	for _, f := range folders {
		if f.ParentID == nil || *f.ParentID == "" {
			roots = append(roots, f)
			continue
		}
		if _, ok := known[*f.ParentID]; !ok {
			// Parent is in the other pool (or missing) — keep the folder visible.
			roots = append(roots, f)
			continue
		}
		byParent[*f.ParentID] = append(byParent[*f.ParentID], f)
	}
	sort.SliceStable(roots, func(i, j int) bool { return roots[i].Name < roots[j].Name })
	for k := range byParent {
		ch := byParent[k]
		sort.SliceStable(ch, func(i, j int) bool { return ch[i].Name < ch[j].Name })
		byParent[k] = ch
	}
	itemsByFolder := map[string][]models.Item{}
	for _, it := range items {
		itemsByFolder[it.FolderID] = append(itemsByFolder[it.FolderID], it)
	}
	for k := range itemsByFolder {
		ch := itemsByFolder[k]
		sort.SliceStable(ch, func(i, j int) bool { return ch[i].Name < ch[j].Name })
		itemsByFolder[k] = ch
	}

	var build func(models.Folder, int) templates.CatalogNode
	build = func(f models.Folder, depth int) templates.CatalogNode {
		icon := f.IconRef
		if icon == "" {
			icon = "folder"
		}
		node := templates.CatalogNode{
			ID: f.ID, Name: f.Name, Href: folderBase + "/" + f.ID, Kind: "folder",
			Icon: icon, Depth: depth, Active: f.ID == activeFolder && activeItem == "",
		}
		for _, child := range byParent[f.ID] {
			node.Children = append(node.Children, build(child, depth+1))
		}
		for _, it := range itemsByFolder[f.ID] {
			if it.Type == models.ItemTypeVPN {
				continue
			}
			node.Children = append(node.Children, templates.CatalogNode{
				ID: it.ID, Name: it.Name, Href: itemBase + "/" + it.ID, Kind: string(it.Type),
				Icon: itemIcon(it.Type), Depth: depth + 1, Active: it.ID == activeItem,
			})
		}
		return node
	}
	out := make([]templates.CatalogNode, 0, len(roots))
	for _, root := range roots {
		out = append(out, build(root, 0))
	}
	for _, it := range items {
		if _, ok := known[it.FolderID]; ok {
			continue
		}
		if it.Type == models.ItemTypeVPN {
			continue
		}
		out = append(out, templates.CatalogNode{
			ID: it.ID, Name: it.Name, Href: itemBase + "/" + it.ID, Kind: string(it.Type),
			Icon: itemIcon(it.Type), Depth: 0, Active: it.ID == activeItem,
		})
	}
	return unwrapCatalogRoot(out)
}

func isCatalogRootName(name string) bool {
	n := strings.TrimSpace(name)
	return strings.EqualFold(n, "Connections") || strings.EqualFold(n, "Private")
}

func isCatalogRootFolder(f *models.Folder) bool {
	if f == nil {
		return false
	}
	if f.ParentID != nil && *f.ParentID != "" {
		return false
	}
	return isCatalogRootName(f.Name)
}

func unwrapCatalogRoot(nodes []templates.CatalogNode) []templates.CatalogNode {
	out := make([]templates.CatalogNode, 0, len(nodes))
	for _, n := range nodes {
		if n.Kind == "folder" && isCatalogRootName(n.Name) {
			out = append(out, redepthCatalog(n.Children, 0)...)
			continue
		}
		out = append(out, n)
	}
	return out
}

func redepthCatalog(nodes []templates.CatalogNode, depth int) []templates.CatalogNode {
	out := make([]templates.CatalogNode, 0, len(nodes))
	for _, n := range nodes {
		n.Depth = depth
		n.Children = redepthCatalog(n.Children, depth+1)
		out = append(out, n)
	}
	return out
}

func itemIcon(t models.ItemType) string {
	switch t {
	case models.ItemTypeRDP:
		return "monitor"
	case models.ItemTypeSSH:
		return "terminal"
	case models.ItemTypeWeb:
		return "globe"
	case models.ItemTypeVPN:
		return "shield"
	case models.ItemTypeCredential:
		return "key-round"
	case models.ItemTypeSync:
		return "refresh-cw"
	default:
		return "file"
	}
}

func catalogRootFolder(folders []models.Folder) *models.Folder {
	for i := range folders {
		f := folders[i]
		if (f.ParentID == nil || *f.ParentID == "") && isCatalogRootName(f.Name) {
			return &folders[i]
		}
	}
	return firstCatalogFolder(folders)
}

func firstCatalogFolder(folders []models.Folder) *models.Folder {
	if root := findConnectionsRoot(folders); root != nil {
		return root
	}
	for i := range folders {
		f := folders[i]
		if f.ParentID == nil || *f.ParentID == "" {
			return &folders[i]
		}
	}
	if len(folders) > 0 {
		return &folders[0]
	}
	return nil
}

func findConnectionsRoot(folders []models.Folder) *models.Folder {
	for i := range folders {
		f := folders[i]
		if (f.ParentID == nil || *f.ParentID == "") && f.Name == "Connections" {
			return &folders[i]
		}
	}
	return nil
}
