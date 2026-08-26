package http

import (
	"context"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/audit"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/vault"
)

const testWG = `[Interface]
PrivateKey = pastedpriv
Address = 10.9.0.2/32

[Peer]
PublicKey = pastedpub
Endpoint = vpn.example:51820
AllowedIPs = 10.9.0.0/24
`

func TestItemFromFormVPNPaste(t *testing.T) {
	item := itemFromForm(formReq(url.Values{
		"type": {"vpn"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"VPN"},
		"provider": {"wireguard"}, "vpn_config": {testWG},
	}))
	var s models.VPNSettings
	if err := json.Unmarshal(item.Settings, &s); err != nil {
		t.Fatal(err)
	}
	if s.PrivateKey != "pastedpriv" || s.Endpoint != "vpn.example:51820" {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(s.ConfigText, "PrivateKey = pastedpriv") {
		t.Fatalf("config text %q", s.ConfigText)
	}
}

func TestAttachFolderVPNFromPaste(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "vpn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	folders, err := st.ListFolders(context.Background(), orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatal(err)
	}
	folder := folders[0]
	h := NewHandlers(st, nil, audit.NewLogger(st), nil, vault.NewClient(""), models.Capabilities{}, nil, nil)
	r := formReq(url.Values{
		"vpn_mode": {"specific"}, "provider": {"wireguard"}, "vpn_config": {testWG},
	})
	id, err := h.attachVPN(context.Background(), r, &folder, folder.VPNItemID)
	if err != nil {
		t.Fatal(err)
	}
	if id == nil {
		t.Fatal("expected vpn item")
	}
	it, err := st.GetItem(context.Background(), *id)
	if err != nil {
		t.Fatal(err)
	}
	if it.Type != models.ItemTypeVPN {
		t.Fatalf("type %s", it.Type)
	}
	var s models.VPNSettings
	_ = json.Unmarshal(it.Settings, &s)
	if s.PrivateKey != "pastedpriv" || s.Endpoint != "vpn.example:51820" {
		t.Fatalf("%+v", s)
	}
	_ = user
}
