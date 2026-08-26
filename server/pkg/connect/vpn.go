package connect

import (
	"strings"

	"github.com/rhw/remotely/server/pkg/models"
)

// CatalogVPNName is the name shown for a VPN catalog entry.
// Generic importer defaults (empty / vendor placeholders) become "VPN".
func CatalogVPNName(name string) string {
	n := strings.TrimSpace(name)
	switch strings.ToLower(n) {
	case "", "devolutions", "vpn devolutions":
		return "VPN"
	default:
		return n
	}
}

// EffectiveItemVPN returns the VPN item id a connection should use.
// inherit walks parent folders (Devolutions-style); none disables; specific uses the item's VPN.
func EffectiveItemVPN(item models.Item, folders []models.Folder) *string {
	mode := item.VPNMode
	if mode == "" {
		if item.VPNItemID != nil {
			return item.VPNItemID
		}
		mode = models.VPNModeInherit
	}
	switch mode {
	case models.VPNModeNone:
		return nil
	case models.VPNModeSpecific:
		return item.VPNItemID
	default:
		return EffectiveFolderVPN(item.FolderID, folders)
	}
}

// EffectiveFolderVPN walks from folderID toward the root until a folder
// pins a VPN or explicitly disables inheritance.
func EffectiveFolderVPN(folderID string, folders []models.Folder) *string {
	byID := make(map[string]models.Folder, len(folders))
	for _, f := range folders {
		byID[f.ID] = f
	}
	seen := make(map[string]bool)
	id := folderID
	for id != "" && !seen[id] {
		seen[id] = true
		f, ok := byID[id]
		if !ok {
			return nil
		}
		mode := f.VPNMode
		if mode == "" {
			if f.VPNItemID != nil {
				return f.VPNItemID
			}
			mode = models.VPNModeInherit
		}
		switch mode {
		case models.VPNModeNone:
			return nil
		case models.VPNModeSpecific:
			return f.VPNItemID
		default:
			if f.ParentID == nil {
				return nil
			}
			id = *f.ParentID
		}
	}
	return nil
}

func VPNItemByID(id *string, items []models.Item) *models.Item {
	if id == nil {
		return nil
	}
	for i := range items {
		if items[i].ID == *id {
			return &items[i]
		}
	}
	return nil
}

func NormalizeVPNMode(raw string, fallback models.VPNMode) models.VPNMode {
	switch models.VPNMode(raw) {
	case models.VPNModeInherit, models.VPNModeNone, models.VPNModeSpecific:
		return models.VPNMode(raw)
	default:
		if fallback == "" {
			return models.VPNModeInherit
		}
		return fallback
	}
}

func OptionalID(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
