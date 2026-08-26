package vault

import (
	"encoding/json"
	"testing"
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
