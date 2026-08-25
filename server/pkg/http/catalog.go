package http

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"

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
	folders, _ := h.store.ListFolders(ctx, orgs[0].ID)
	items, _ := h.store.ListItemsByOrg(ctx, orgs[0].ID)
	data.Tree = catalogTree(folders, items, data.ActiveFolder, data.ActiveItem)
	if b, err := json.Marshal(data.Tree); err == nil {
		data.TreeJSON = string(b)
	}
}

func catalogTree(folders []models.Folder, items []models.Item, activeFolder, activeItem string) []templates.CatalogNode {
	byParent := map[string][]models.Folder{}
	var roots []models.Folder
	for _, f := range folders {
		if f.ParentID == nil || *f.ParentID == "" {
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
			ID: f.ID, Name: f.Name, Href: "/folders/" + f.ID, Kind: "folder",
			Icon: icon, Depth: depth, Active: f.ID == activeFolder && activeItem == "",
		}
		for _, child := range byParent[f.ID] {
			node.Children = append(node.Children, build(child, depth+1))
		}
		for _, it := range itemsByFolder[f.ID] {
			node.Children = append(node.Children, templates.CatalogNode{
				ID: it.ID, Name: it.Name, Href: "/items/" + it.ID, Kind: string(it.Type),
				Icon: itemIcon(it.Type), Depth: depth + 1, Active: it.ID == activeItem,
			})
		}
		return node
	}
	out := make([]templates.CatalogNode, 0, len(roots))
	for _, root := range roots {
		out = append(out, build(root, 0))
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
