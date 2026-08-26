package term

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestOpenSSHRequiresHost(t *testing.T) {
	h := NewHub()
	if _, err := h.OpenSSH(Credentials{Username: "root"}); err == nil {
		t.Fatal("expected host error")
	}
	if _, err := h.OpenSSH(Credentials{Host: "127.0.0.1"}); err == nil {
		t.Fatal("expected username error")
	}
}

func TestOpenWeb(t *testing.T) {
	h := NewHub()
	info, err := h.OpenWeb("Portal", "item-1", "fw.example.local")
	if err != nil {
		t.Fatal(err)
	}
	if info.Kind != "web" || info.URL != "https://fw.example.local" || info.Host != "fw.example.local" {
		t.Fatalf("%+v", info)
	}
	got, ok := h.GetInfo(info.ID)
	if !ok || got.URL != info.URL {
		t.Fatalf("get %+v %v", got, ok)
	}
	if err := h.Close(info.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.GetInfo(info.ID); ok {
		t.Fatal("expected closed")
	}
}

func TestParseWebURL(t *testing.T) {
	u, err := ParseWebURL("https://example.com/app")
	if err != nil || u.String() != "https://example.com/app" {
		t.Fatalf("%v %v", u, err)
	}
	u, err = ParseWebURL("10.1.1.1:8443")
	if err != nil || u.Scheme != "https" || u.Host != "10.1.1.1:8443" {
		t.Fatalf("%v %v", u, err)
	}
	if _, err := ParseWebURL("javascript:alert(1)"); err == nil {
		t.Fatal("expected reject")
	}
	if _, err := ParseWebURL("file:///etc/passwd"); err == nil {
		t.Fatal("expected reject")
	}
	if _, err := ParseWebURL(""); err == nil {
		t.Fatal("expected reject")
	}
}

func TestSSHAuthMethodsPrivateKey(t *testing.T) {
	pemKey := mustOpenSSHKey(t)
	methods, err := sshAuthMethods(Credentials{PrivateKey: pemKey})
	if err != nil || len(methods) != 1 {
		t.Fatalf("key auth: %d %v", len(methods), err)
	}
	methods, err = sshAuthMethods(Credentials{PrivateKey: pemKey, Password: "pw"})
	if err != nil || len(methods) < 2 {
		t.Fatalf("key+password: %d %v", len(methods), err)
	}
	if _, err := sshAuthMethods(Credentials{PrivateKey: "not-a-key"}); err == nil {
		t.Fatal("expected parse error")
	}
}

func mustOpenSSHKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	raw := pem.EncodeToMemory(block)
	if !strings.Contains(string(raw), "BEGIN OPENSSH PRIVATE KEY") {
		t.Fatalf("unexpected pem %s", raw)
	}
	return string(raw)
}
