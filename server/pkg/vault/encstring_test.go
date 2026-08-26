package vault

import (
	"encoding/json"
	"testing"
)

func TestEncStringRoundTrip(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i + 3)
	}
	enc, err := EncryptType2("hello vault", key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEncString(enc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parsed.Decrypt(key)
	if err != nil {
		t.Fatal(err)
	}
	if got != "hello vault" {
		t.Fatalf("got %q", got)
	}
}

func TestEncStringUnmarshalJSONString(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i + 1)
	}
	enc, err := EncryptType2("Name", key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(enc)
	var es EncString
	if err := json.Unmarshal(raw, &es); err != nil {
		t.Fatal(err)
	}
	got, err := es.Decrypt(key)
	if err != nil || got != "Name" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestSearchPersonalSkipsOrgCiphers(t *testing.T) {
	key := make([]byte, 64)
	org := "org-1"
	nameEnc, err := EncryptType2("Shared Secret", key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := ParseEncString(nameEnc)
	c := &Client{unlocked: true, userKey: key, ciphers: []Cipher{
		{ID: "p1", Type: 1, Name: mustEnc(t, key, "VPN Prod")},
		{ID: "o1", Type: 1, OrganizationID: &org, Name: parsed},
	}}
	hits := c.SearchPersonal("vpn")
	if len(hits) != 1 || hits[0].ID != "p1" {
		t.Fatalf("%+v", hits)
	}
	if hit := c.FindPersonalByName("VPN Prod"); hit == nil || hit.ID != "p1" {
		t.Fatalf("exact: %+v", hit)
	}
	if c.FindPersonalByName("Shared Secret") != nil {
		t.Fatal("org cipher must not match personal search")
	}
	shared := c.SearchShared("")
	if len(shared) != 1 || shared[0].ID != "o1" {
		t.Fatalf("shared must stay separate: %+v", shared)
	}
	if len(c.SearchShared("vpn")) != 0 {
		t.Fatal("shared must not include personal logins")
	}
}

func mustEnc(t *testing.T, key []byte, name string) EncString {
	t.Helper()
	s, err := EncryptType2(name, key)
	if err != nil {
		t.Fatal(err)
	}
	es, err := ParseEncString(s)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestParseEncStringRejectsEmpty(t *testing.T) {
	if _, err := ParseEncString(""); err == nil {
		t.Fatal("expected error")
	}
	if _, err := ParseEncString("nope"); err == nil {
		t.Fatal("expected invalid")
	}
}

func TestParseEncStringType0(t *testing.T) {
	es, err := ParseEncString("0.aW52YWxpZA==|Y3BoZXI=")
	if err != nil {
		t.Fatal(err)
	}
	if es.Type != 0 || es.Data != "aW52YWxpZA==|Y3BoZXI=" {
		t.Fatalf("%+v", es)
	}
}
