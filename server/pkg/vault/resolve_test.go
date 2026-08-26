package vault

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestInferCredentialMode(t *testing.T) {
	cid := "cipher-1"
	if got := InferCredentialMode([]byte(`{"credential_mode":"linked"}`), nil); got != CredModeLinked {
		t.Fatalf("mode field: %s", got)
	}
	if got := InferCredentialMode([]byte(`{}`), &cid); got != CredModeLinked {
		t.Fatalf("cipher: %s", got)
	}
	if got := InferCredentialMode([]byte(`{"vault_search":"#ARCNET_SSH"}`), nil); got != CredModeSearch {
		t.Fatalf("search: %s", got)
	}
	if got := InferCredentialMode([]byte(`{"username":"root"}`), nil); got != CredModeStatic {
		t.Fatalf("static: %s", got)
	}
	if got := InferCredentialMode([]byte(`{}`), nil); got != CredModeSearch {
		t.Fatalf("default: %s", got)
	}
}

func TestResolveLoginStatic(t *testing.T) {
	u, p, err := ResolveLogin(nil, []byte(`{"credential_mode":"static","username":"root","password":"secret"}`), nil, "host")
	if err != nil || u != "root" || p != "secret" {
		t.Fatalf("%s %s %v", u, p, err)
	}
}

func TestResolveLoginSearchPrivateFromShared(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i + 5)
	}
	org := "org-1"
	c := &Client{unlocked: true, userKey: key, ciphers: []Cipher{
		loginCipher(t, key, "p1", "", "ARCNET_SSH", "arcnet", "pw1"),
		loginCipher(t, key, "o1", org, "Shared Jump", "shared", "pw2"),
	}}
	u, p, err := ResolveLogin(c, []byte(`{"vault_search":"#ARCNET_SSH"}`), nil, "some-shared-ssh")
	if err != nil || u != "arcnet" || p != "pw1" {
		t.Fatalf("private by hash name: %s %s %v", u, p, err)
	}
	u, p, err = ResolveLogin(c, []byte(`{"vault_search":"ARCNET_SSH"}`), nil, "")
	if err != nil || u != "arcnet" {
		t.Fatalf("private by plain name: %s %v", u, err)
	}
	u, p, err = ResolveLogin(c, []byte(`{"vault_search":"Shared Jump"}`), nil, "")
	if err != nil || u != "shared" || p != "pw2" {
		t.Fatalf("shared login: %s %s %v", u, p, err)
	}
}

func TestSearchAllIncludesPrivateAndShared(t *testing.T) {
	key := make([]byte, 64)
	org := "org-1"
	c := &Client{unlocked: true, userKey: key, ciphers: []Cipher{
		loginCipher(t, key, "p1", "", "VPN Prod", "u1", "x"),
		loginCipher(t, key, "o1", org, "VPN Shared", "u2", "y"),
	}}
	hits := c.SearchAll("vpn")
	if len(hits) != 2 {
		t.Fatalf("%+v", hits)
	}
	if hits[0].Source != "private" || hits[1].Source != "shared" {
		t.Fatalf("order/source %+v", hits)
	}
	if c.FindLoginByName("#VPN Prod") == nil || c.FindLoginByName("#VPN Prod").ID != "p1" {
		t.Fatal("hash prefix should match private name")
	}
}

func loginCipher(t *testing.T, key []byte, id, org, name, user, pass string) Cipher {
	t.Helper()
	cp := Cipher{ID: id, Type: 1, Name: mustEnc(t, key, name), Login: &LoginCipher{
		Username: mustEnc(t, key, user),
		Password: mustEnc(t, key, pass),
	}}
	if org != "" {
		cp.OrganizationID = &org
	}
	return cp
}

func TestInferCredentialModeJSON(t *testing.T) {
	raw, _ := json.Marshal(map[string]string{"username": "a", "vault_search": "#X"})
	if InferCredentialMode(raw, nil) != CredModeSearch {
		t.Fatal("search string wins over username when mode unset")
	}
}

func TestResolveSecretCatalogCredential(t *testing.T) {
	items := []models.Item{{
		ID: "c1", Name: "#ARCNET_USER", Type: models.ItemTypeCredential,
		Settings: []byte(`{"username":"arcnet","password":"pw"}`),
	}}
	sec, err := ResolveSecret(nil, []byte(`{"vault_search":"#ARCNET_USER"}`), nil, "jump", items)
	if err != nil || sec.Username != "arcnet" || sec.Password != "pw" {
		t.Fatalf("%+v %v", sec, err)
	}
	sec, err = ResolveSecret(nil, []byte(`{"vault_search":"ARCNET_USER"}`), nil, "", items)
	if err != nil || sec.Username != "arcnet" {
		t.Fatalf("hash prefix: %+v %v", sec, err)
	}
}

func TestResolveSecretSSHKeyCipher(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i + 7)
	}
	c := &Client{unlocked: true, userKey: key, ciphers: []Cipher{
		sshKeyCipher(t, key, "k1", "", "ARCNET_SSH", "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n", "ssh-ed25519 AAAA"),
	}}
	sec, err := ResolveSecret(c, []byte(`{"vault_search":"#ARCNET_SSH"}`), nil, "hv", nil)
	if err != nil || sec.PrivateKey == "" || sec.PublicKey != "ssh-ed25519 AAAA" {
		t.Fatalf("%+v %v", sec, err)
	}
	if c.FindLoginByName("#ARCNET_SSH") == nil || c.FindLoginByName("#ARCNET_SSH").Kind != "ssh_key" {
		t.Fatal("ssh key should be searchable by name")
	}
}

func TestResolveSecretCompanionUser(t *testing.T) {
	items := []models.Item{
		{ID: "k1", Name: "#ARCNET_SSH", Type: models.ItemTypeCredential, Settings: []byte(`{"kind":"ssh_key","private_key":"KEY"}`)},
		{ID: "u1", Name: "#ARCNET_USER", Type: models.ItemTypeCredential, Settings: []byte(`{"username":"arcnet","password":"pw"}`)},
	}
	sec, err := ResolveSecret(nil, []byte(`{"vault_search":"#ARCNET_SSH"}`), nil, "hv", items)
	if err != nil || sec.PrivateKey != "KEY" || sec.Username != "arcnet" || sec.Password != "pw" {
		t.Fatalf("%+v %v", sec, err)
	}
}

func TestCatalogCredentialHitsOffline(t *testing.T) {
	items := []models.Item{
		{ID: "k1", Name: "#ARCNET_SSH", Type: models.ItemTypeCredential, Settings: []byte(`{"kind":"ssh_key"}`)},
		{ID: "u1", Name: "#ARCNET_USER", Type: models.ItemTypeCredential, Settings: []byte(`{"kind":"password"}`)},
		{ID: "s1", Name: "jump", Type: models.ItemTypeSSH, Settings: []byte(`{}`)},
	}
	hits := CatalogCredentialHits(items, "#ARCNET")
	if len(hits) != 2 {
		t.Fatalf("%+v", hits)
	}
	if hits[0].Source != "catalog" || hits[0].Kind != "ssh_key" || hits[0].Name != "#ARCNET_SSH" {
		t.Fatalf("%+v", hits[0])
	}
	if CatalogCredentialHits(items, "") != nil {
		t.Fatal("empty query should not dump the catalog")
	}
}

func TestResolveSecretCatalogCredentialEmpty(t *testing.T) {
	items := []models.Item{{
		ID: "k1", Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key","public_key":"ssh-ed25519 AAAA"}`),
	}}
	_, err := ResolveSecret(nil, []byte(`{"vault_search":"#ARCNET_SSH"}`), nil, "hv", items)
	if err == nil || !strings.Contains(err.Error(), `catalog credential "#ARCNET_SSH"`) || !strings.Contains(err.Error(), "private key") {
		t.Fatalf("empty catalog ssh cred: %v", err)
	}
	key := make([]byte, 64)
	c := &Client{unlocked: true, userKey: key}
	_, err = ResolveSecret(c, []byte(`{"vault_search":"#ARCNET_SSH"}`), nil, "hv", items)
	if err == nil || !strings.Contains(err.Error(), "no matching vault login") {
		t.Fatalf("unlocked empty catalog: %v", err)
	}
}

func sshKeyCipher(t *testing.T, key []byte, id, org, name, priv, pub string) Cipher {
	t.Helper()
	cp := Cipher{ID: id, Type: CipherSSHKey, Name: mustEnc(t, key, name), SshKey: &SshKeyCipher{
		PrivateKey: mustEnc(t, key, priv), PublicKey: mustEnc(t, key, pub),
	}}
	if org != "" {
		cp.OrganizationID = &org
	}
	return cp
}
