package rdmimport

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
)

func TestBuildPlanVPNInherit(t *testing.T) {
	xml := `<?xml version="1.0" encoding="utf-8"?>
<WireGuardVPNConfiguration>
  <Addresses><string>10.0.0.2/32</string></Addresses>
  <DNS><string>10.0.0.1</string></DNS>
  <TunnelName>AVB</TunnelName>
  <PrivateKey>privtest</PrivateKey>
  <Peers>
    <WireGuardVPNPeer>
      <Endpoint>vpn.example:51820</Endpoint>
      <AllowedIPs><string>192.168.0.0/16</string></AllowedIPs>
      <PublicKey>pubkeytest</PublicKey>
    </WireGuardVPNPeer>
  </Peers>
</WireGuardVPNConfiguration>`
	exp := &Export{
		Connections: []Connection{
			{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", Name: "Kunden", Group: `Kunden`, ConnectionType: rdmGroup},
			{
				ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", Name: "#10091 AVB", Group: `Kunden\#10091 AVB`, ConnectionType: rdmGroup,
				VPN: &VPN{Mode: 3, Application: 5, AddOn: &AddOn{CompressedProperties: deflateB64(xml)}},
			},
			{
				ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb1", Name: "DC", Group: `Kunden\#10091 AVB`, ConnectionType: rdmRDP,
				Url: "192.168.10.2", VPN: &VPN{Mode: 5},
			},
			{
				ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb2", Name: "HV", Group: `Kunden\#10091 AVB`, ConnectionType: rdmSSH,
				Terminal: &Terminal{Host: "192.168.10.5", HostPort: 22}, VPN: &VPN{Mode: 5},
				CredentialPrivateVaultSearchString: "#ARCNET_SSH",
			},
			{
				ID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbb3", Name: "Panel", Group: `Kunden\#10091 AVB`, ConnectionType: rdmWeb,
				WebBrowserUrl: "https://fw.example/",
			},
		},
	}
	plan := BuildPlan("org-1", exp)
	if plan.Stats.Folders != 2 || plan.Stats.RDP != 1 || plan.Stats.SSH != 1 || plan.Stats.Web != 1 || plan.Stats.VPN != 1 {
		t.Fatalf("stats %+v", plan.Stats)
	}
	var avb models.Folder
	for _, f := range plan.Folders {
		if f.Name == "#10091 AVB" {
			avb = f
		}
	}
	if avb.VPNMode != models.VPNModeSpecific || avb.VPNItemID == nil {
		t.Fatalf("folder should pin VPN: %+v", avb)
	}
	var dc models.Item
	for _, it := range plan.Items {
		if it.Name == "DC" {
			dc = it
		}
	}
	if dc.VPNMode != models.VPNModeInherit {
		t.Fatalf("rdp should inherit, got %s", dc.VPNMode)
	}
	got := connect.EffectiveItemVPN(dc, plan.Folders)
	if got == nil || *got != *avb.VPNItemID {
		t.Fatalf("effective VPN %v want %v", got, avb.VPNItemID)
	}
	var vpn models.Item
	for _, it := range plan.Items {
		if it.Type == models.ItemTypeVPN {
			vpn = it
		}
	}
	var vs models.VPNSettings
	if err := json.Unmarshal(vpn.Settings, &vs); err != nil {
		t.Fatal(err)
	}
	if vs.Provider != "wireguard" || vs.ConfigName != "AVB" || vs.Endpoint != "vpn.example:51820" {
		t.Fatalf("vpn settings %+v", vs)
	}
	if vs.PrivateKey != "privtest" || vs.PeerPublicKey != "pubkeytest" {
		t.Fatalf("vpn keys %+v", vs)
	}
	var hv models.Item
	for _, it := range plan.Items {
		if it.Name == "HV" {
			hv = it
		}
	}
	var ssh models.SSHSettings
	if err := json.Unmarshal(hv.Settings, &ssh); err != nil {
		t.Fatal(err)
	}
	if ssh.VaultSearch != "#ARCNET_SSH" || ssh.Host != "192.168.10.5" {
		t.Fatalf("ssh settings %+v", ssh)
	}
}

func TestBuildPlanVPNGenericTunnelName(t *testing.T) {
	xml := strings.ReplaceAll(`<?xml version="1.0" encoding="utf-8"?>
<WireGuardVPNConfiguration>
  <Addresses><string>10.0.0.2/32</string></Addresses>
  <TunnelName>Devolutions</TunnelName>
  <PrivateKey>privtest</PrivateKey>
  <Peers>
    <WireGuardVPNPeer>
      <Endpoint>vpn.example:51820</Endpoint>
      <AllowedIPs><string>192.168.0.0/16</string></AllowedIPs>
      <PublicKey>pubkeytest</PublicKey>
    </WireGuardVPNPeer>
  </Peers>
</WireGuardVPNConfiguration>`, "\t", "")
	plan := BuildPlan("org-1", &Export{Connections: []Connection{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", Name: "Kunde", Group: "Kunde", ConnectionType: rdmGroup,
			VPN: &VPN{Mode: 3, Application: 5, AddOn: &AddOn{CompressedProperties: deflateB64(xml)}}},
	}})
	var vpn models.Item
	for _, it := range plan.Items {
		if it.Type == models.ItemTypeVPN {
			vpn = it
		}
	}
	if vpn.Name != "VPN" {
		t.Fatalf("catalog name %q want VPN", vpn.Name)
	}
	var vs models.VPNSettings
	if err := json.Unmarshal(vpn.Settings, &vs); err != nil {
		t.Fatal(err)
	}
	if vs.ConfigName != "Devolutions" {
		t.Fatalf("keep tunnel config name, got %q", vs.ConfigName)
	}
}

func TestApplyRoundTrip(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "imp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = user
	orgs, _ := st.ListOrganizations(context.Background())
	exp := &Export{Connections: []Connection{
		{ID: "cccccccc-cccc-cccc-cccc-ccccccccccc1", Name: "Kunden", Group: `Kunden`, ConnectionType: rdmGroup},
		{ID: "dddddddd-dddd-dddd-dddd-ddddddddddd1", Name: "DC", Group: `Kunden`, ConnectionType: rdmRDP, Url: "10.1.1.1"},
	}}
	plan := BuildPlan(orgs[0].ID, exp)
	res, err := Apply(context.Background(), st, orgs[0].ID, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res.CreatedFolders < 1 || res.CreatedItems != 1 {
		t.Fatalf("apply %+v", res)
	}
	res2, err := Apply(context.Background(), st, orgs[0].ID, plan)
	if err != nil {
		t.Fatal(err)
	}
	if res2.UpdatedFolders < 1 || res2.CreatedItems != 0 {
		t.Fatalf("reimport should update, got %+v", res2)
	}
	it, err := st.GetItem(context.Background(), "dddddddd-dddd-dddd-dddd-ddddddddddd1")
	if err != nil || it.Name != "DC" || it.Type != models.ItemTypeRDP {
		t.Fatalf("item %+v %v", it, err)
	}
}

func deflateB64(s string) string {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestBuildPlanRootItemsAndMissingFolder(t *testing.T) {
	exp := &Export{Connections: []Connection{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", Name: "#ARCNET_SSH", ConnectionType: rdmCredential},
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", Name: "#ARCNET_USER", ConnectionType: rdmCredential},
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3", Name: "PW-Sync", Group: "PWs", ConnectionType: rdmSync},
	}}
	plan := BuildPlan("org-1", exp)
	if plan.Stats.Credentials != 2 || plan.Stats.Sync != 1 {
		t.Fatalf("stats %+v", plan.Stats)
	}
	if plan.Stats.Skipped != 0 {
		t.Fatalf("skipped %+v", plan.Stats)
	}
	var root, pws models.Folder
	for _, f := range plan.Folders {
		switch f.Name {
		case "Connections":
			root = f
		case "PWs":
			pws = f
		}
	}
	if root.ID == "" || pws.ID == "" {
		t.Fatalf("folders %+v", plan.Folders)
	}
	if pws.ParentID != nil {
		t.Fatalf("PWs should be a root, parent %+v", pws.ParentID)
	}
	byName := map[string]models.Item{}
	for _, it := range plan.Items {
		byName[it.Name] = it
	}
	if byName["#ARCNET_SSH"].FolderID != root.ID || byName["#ARCNET_USER"].FolderID != root.ID {
		t.Fatalf("root creds %+v", byName)
	}
	if byName["PW-Sync"].FolderID != pws.ID {
		t.Fatalf("sync folder %s want %s", byName["PW-Sync"].FolderID, pws.ID)
	}

	priv := models.Folder{ID: "priv-root", Name: "Private"}
	NestUnder(&plan, priv)
	byName = map[string]models.Item{}
	for _, it := range plan.Items {
		byName[it.Name] = it
	}
	if byName["#ARCNET_SSH"].FolderID != priv.ID {
		t.Fatalf("private root cred folder %s", byName["#ARCNET_SSH"].FolderID)
	}
	var nestedPWs models.Folder
	for _, f := range plan.Folders {
		if f.Name == "PWs" {
			nestedPWs = f
		}
	}
	if nestedPWs.ParentID == nil || *nestedPWs.ParentID != priv.ID {
		t.Fatalf("PWs parent %+v", nestedPWs.ParentID)
	}
	if byName["PW-Sync"].FolderID != nestedPWs.ID {
		t.Fatalf("sync still in PWs %s", byName["PW-Sync"].FolderID)
	}
}

func TestBuildPlanCredentialFields(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICWObGbKdQ2yMmBJuRI7IDT3SaqbYM8fLSRLCxoNJT0P alex@host"
	exp := &Export{Connections: []Connection{
		{
			ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", Name: "#ARCNET_SSH", ConnectionType: rdmCredential,
			Credentials: &CredentialBlob{CredentialType: rdmCredSSHKey, PrivateKeyType: 1, PublicKey: pub + "\n"},
		},
		{
			ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", Name: "#ARCNET_USER", ConnectionType: rdmCredential,
			Credentials: &CredentialBlob{UserName: "arcnet", Password: "T5Zdk6BPIIZgxqax+nRKMBN4H2+JUDTx"},
		},
	}}
	plan := BuildPlan("org-1", exp)
	byName := map[string]models.Item{}
	for _, it := range plan.Items {
		byName[it.Name] = it
	}
	var ssh models.CredentialSettings
	if err := json.Unmarshal(byName["#ARCNET_SSH"].Settings, &ssh); err != nil {
		t.Fatal(err)
	}
	if ssh.Kind != models.CredKindSSHKey || ssh.PublicKey != pub {
		t.Fatalf("ssh cred %+v", ssh)
	}
	if ssh.PrivateKey != "" {
		t.Fatal("encrypted private key must not be imported")
	}
	var user models.CredentialSettings
	if err := json.Unmarshal(byName["#ARCNET_USER"].Settings, &user); err != nil {
		t.Fatal(err)
	}
	if user.Kind != models.CredKindPassword || user.Username != "arcnet" {
		t.Fatalf("user cred %+v", user)
	}
	if user.Password != "" {
		t.Fatal("RDM ciphertext password must not be imported")
	}
}

func TestBuildPlanParentPathFolder(t *testing.T) {
	exp := &Export{Connections: []Connection{
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1", Name: "PWs", Group: "", ConnectionType: rdmGroup},
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa2", Name: "PW-Sync", Group: "PWs", ConnectionType: rdmSync},
		{ID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa3", Name: "#ARCNET_SSH", Group: "", ConnectionType: rdmCredential},
	}}
	plan := BuildPlan("org-1", exp)
	if plan.Stats.Folders != 2 || plan.Stats.Sync != 1 || plan.Stats.Credentials != 1 || plan.Stats.Skipped != 0 {
		t.Fatalf("stats %+v folders %d", plan.Stats, len(plan.Folders))
	}
	var pws, root models.Folder
	for _, f := range plan.Folders {
		switch f.Name {
		case "PWs":
			pws = f
		case "Connections":
			root = f
		}
	}
	if pws.ID != "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaa1" {
		t.Fatalf("should keep exported PWs folder, got %+v", pws)
	}
	if root.ID == "" {
		t.Fatal("empty-group items need a Connections root")
	}
	for _, it := range plan.Items {
		switch it.Name {
		case "PW-Sync":
			if it.FolderID != pws.ID {
				t.Fatalf("sync in %s", it.FolderID)
			}
		case "#ARCNET_SSH":
			if it.FolderID != root.ID {
				t.Fatalf("cred in %s want root", it.FolderID)
			}
		}
	}
}

func TestBuildPlanFromRDMExportFile(t *testing.T) {
	p := "/Users/alex/.cursor/projects/Users-alex-Projekte-RHW-remote-desktop-manager/uploads/export_rdm-L1-L1-0.json"
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Skip("RDM export fixture not present")
	}
	exp, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	plan := BuildPlan("org", exp)
	if plan.Stats.Folders != 121 {
		t.Fatalf("folders %d", plan.Stats.Folders)
	}
	if plan.Stats.RDP != 55 || plan.Stats.SSH != 66 || plan.Stats.Web != 53 {
		t.Fatalf("sessions %+v", plan.Stats)
	}
	if plan.Stats.VPN != 8 {
		t.Fatalf("vpn addons %d want 8", plan.Stats.VPN)
	}
	if plan.Stats.Credentials != 183 || plan.Stats.Sync != 9 {
		t.Fatalf("vault entries %+v", plan.Stats)
	}
	for _, w := range plan.Stats.Warnings {
		if strings.Contains(w, "parent path not found") || strings.Contains(w, "folder not found") {
			t.Fatalf("folder tree gap: %s", w)
		}
	}
}
