package http

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/vault"
)

func TestItemFromFormCredentialModes(t *testing.T) {
	search := itemFromForm(formReq(url.Values{
		"type": {"ssh"}, "host": {"10.0.0.1"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"Jump"},
		"credential_mode": {"search"}, "vault_search": {"#ARCNET_SSH"},
	}))
	var raw map[string]interface{}
	_ = json.Unmarshal(search.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeSearch || raw["vault_search"] != "#ARCNET_SSH" {
		t.Fatalf("search %+v", raw)
	}
	if search.CredentialCipherID != nil {
		t.Fatal("search must not keep a cipher id")
	}

	static := itemFromForm(formReq(url.Values{
		"type": {"ssh"}, "host": {"10.0.0.1"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"Jump"},
		"credential_mode": {"static"}, "username": {"root"}, "password": {"pw"},
	}))
	_ = json.Unmarshal(static.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeStatic || raw["username"] != "root" || raw["password"] != "pw" {
		t.Fatalf("static %+v", raw)
	}
	if static.CredentialCipherID != nil {
		t.Fatal("static must not keep a cipher id")
	}

	linked := itemFromForm(formReq(url.Values{
		"type": {"rdp"}, "host": {"dc"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"DC"},
		"credential_mode": {"linked"}, "credential_cipher_id": {"cipher-9"}, "vault_search": {"ARCNET_SSH"},
	}))
	_ = json.Unmarshal(linked.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeLinked || raw["vault_search"] != "ARCNET_SSH" {
		t.Fatalf("linked %+v", raw)
	}
	if linked.CredentialCipherID == nil || *linked.CredentialCipherID != "cipher-9" {
		t.Fatalf("linked cipher %+v", linked.CredentialCipherID)
	}

	cred := itemFromForm(formReq(url.Values{
		"type": {"credential"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"#ARCNET_SSH"},
		"cred_kind": {"ssh_key"}, "username": {"arcnet"}, "public_key": {"ssh-ed25519 AAAA"}, "private_key": {"-----BEGIN OPENSSH PRIVATE KEY-----\nxxx\n"},
	}))
	_ = json.Unmarshal(cred.Settings, &raw)
	if raw["kind"] != "ssh_key" || raw["username"] != "arcnet" || raw["public_key"] != "ssh-ed25519 AAAA" {
		t.Fatalf("credential %+v", raw)
	}
	if raw["private_key"] == nil || cred.VPNMode != "none" {
		t.Fatalf("credential secrets/vpn %+v %s", raw, cred.VPNMode)
	}
}

func formReq(v url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}
