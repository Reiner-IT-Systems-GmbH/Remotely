package connect

import (
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func strPtr(s string) *string { return &s }

func TestCatalogVPNName(t *testing.T) {
	cases := map[string]string{
		"":                "VPN",
		"Devolutions":     "VPN",
		"devolutions":     "VPN",
		"VPN Devolutions": "VPN",
		"AVB":             "AVB",
		"Stuttgart":       "Stuttgart",
	}
	for in, want := range cases {
		if got := CatalogVPNName(in); got != want {
			t.Errorf("CatalogVPNName(%q)=%q want %q", in, got, want)
		}
	}
}

func TestEffectiveFolderVPN(t *testing.T) {
	rootVPN := "vpn-root"
	childVPN := "vpn-child"
	root := models.Folder{ID: "root", Name: "Kunde", VPNMode: models.VPNModeSpecific, VPNItemID: &rootVPN}
	child := models.Folder{ID: "child", ParentID: strPtr("root"), Name: "Standort", VPNMode: models.VPNModeInherit}
	blocked := models.Folder{ID: "blocked", ParentID: strPtr("root"), Name: "Lokal", VPNMode: models.VPNModeNone}
	override := models.Folder{ID: "override", ParentID: strPtr("root"), Name: "DMZ", VPNMode: models.VPNModeSpecific, VPNItemID: &childVPN}

	folders := []models.Folder{root, child, blocked, override}

	if got := EffectiveFolderVPN("child", folders); got == nil || *got != rootVPN {
		t.Fatalf("child should inherit root VPN, got %v", got)
	}
	if got := EffectiveFolderVPN("blocked", folders); got != nil {
		t.Fatalf("blocked folder should stop inheritance, got %v", got)
	}
	if got := EffectiveFolderVPN("override", folders); got == nil || *got != childVPN {
		t.Fatalf("override should use its own VPN, got %v", got)
	}
}

func TestEffectiveItemVPN(t *testing.T) {
	rootVPN := "vpn-root"
	itemVPN := "vpn-item"
	root := models.Folder{ID: "root", VPNMode: models.VPNModeSpecific, VPNItemID: &rootVPN}
	folders := []models.Folder{root}

	inherit := models.Item{ID: "1", FolderID: "root", VPNMode: models.VPNModeInherit}
	if got := EffectiveItemVPN(inherit, folders); got == nil || *got != rootVPN {
		t.Fatalf("inherit should use folder VPN, got %v", got)
	}

	none := models.Item{ID: "2", FolderID: "root", VPNMode: models.VPNModeNone, VPNItemID: &itemVPN}
	if got := EffectiveItemVPN(none, folders); got != nil {
		t.Fatalf("none should ignore folder and item VPN, got %v", got)
	}

	specific := models.Item{ID: "3", FolderID: "root", VPNMode: models.VPNModeSpecific, VPNItemID: &itemVPN}
	if got := EffectiveItemVPN(specific, folders); got == nil || *got != itemVPN {
		t.Fatalf("specific should use item VPN, got %v", got)
	}

	legacy := models.Item{ID: "4", FolderID: "root", VPNItemID: &itemVPN}
	if got := EffectiveItemVPN(legacy, folders); got == nil || *got != itemVPN {
		t.Fatalf("legacy vpn_item_id without mode should stay specific, got %v", got)
	}
}
