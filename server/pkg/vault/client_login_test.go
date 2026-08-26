package vault

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestUnlockUsesPostPrelogin(t *testing.T) {
	email := "user@example.com"
	password := "master-pass"
	pre := &preloginResponse{Kdf: 0, KdfIterations: 1000}
	pre.applyEmailSalt(email)
	hash, err := HashPassword(password, pre)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := DeriveMasterKey(password, pre)
	if err != nil {
		t.Fatal(err)
	}
	userKey := make([]byte, 64)
	for i := range userKey {
		userKey[i] = byte(i + 9)
	}
	protected, err := EncryptType2(string(userKey), StretchMasterKey(mk))
	if err != nil {
		t.Fatal(err)
	}
	nameEnc, err := EncryptType2("VPN Prod", userKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEncString(nameEnc)
	if err != nil {
		t.Fatal(err)
	}

	sawGetPrelogin := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/accounts/prelogin"):
			if r.Method == http.MethodGet {
				sawGetPrelogin = true
				http.NotFound(w, r)
				return
			}
			if r.Method != http.MethodPost {
				t.Errorf("prelogin method %s", r.Method)
				http.Error(w, "method", 405)
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.Contains(ct, "json") {
				t.Errorf("prelogin content-type %s", ct)
			}
			body, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(body), email) {
				t.Errorf("prelogin body %s", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"kdf": 0, "kdfIterations": 1000, "salt": nil,
			})
		case strings.HasSuffix(r.URL.Path, "/connect/token"):
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if r.Form.Get("password") != hash {
				http.Error(w, "bad hash", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "tok",
				"Key":          protected,
			})
		case r.URL.Path == "/api/sync":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Ciphers": []Cipher{{ID: "p1", Type: 1, Name: parsed}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(srv.URL)
	if err := c.Unlock(t.Context(), email, password); err != nil {
		t.Fatal(err)
	}
	if sawGetPrelogin {
		t.Fatal("must not GET prelogin")
	}
	if hit := c.FindPersonalByName("VPN Prod"); hit == nil || hit.ID != "p1" {
		t.Fatalf("missing login: %+v", hit)
	}
}

func TestUnlockLegacySnapshotPBKDF264(t *testing.T) {
	password := "master-pass"
	salt := base64.StdEncoding.EncodeToString([]byte("vault-salt-bytes"))
	pre := &preloginResponse{Kdf: 0, KdfIterations: 1000, Salt: salt}
	legacy, err := deriveLegacyMasterKey64(password, pre)
	if err != nil {
		t.Fatal(err)
	}
	userKey := make([]byte, 64)
	for i := range userKey {
		userKey[i] = byte(i + 3)
	}
	protected, err := EncryptType2(string(userKey), legacy)
	if err != nil {
		t.Fatal(err)
	}
	ciphers, err := json.Marshal([]Cipher{{ID: "p1", Type: 1, Name: mustEnc(t, userKey, "Legacy VPN")}})
	if err != nil {
		t.Fatal(err)
	}
	snap := &models.VaultSnapshot{
		Email: "u@test", ProtectedKey: protected, Ciphers: ciphers,
		Kdf: 0, KdfIterations: 1000, Salt: salt,
	}
	c := NewClient("")
	if err := c.UnlockFromSnapshot(snap, password); err != nil {
		t.Fatal(err)
	}
	if hit := c.FindPersonalByName("Legacy VPN"); hit == nil || hit.ID != "p1" {
		t.Fatalf("missing login: %+v", hit)
	}
}

func TestDecryptUserKeyStretches32ByteMasterKey(t *testing.T) {
	password := "asdfasdf"
	pre := &preloginResponse{Kdf: 0, KdfIterations: 1000}
	pre.applyEmailSalt("user@example.com")
	mk, err := DeriveMasterKey(password, pre)
	if err != nil {
		t.Fatal(err)
	}
	userKey := make([]byte, 64)
	for i := range userKey {
		userKey[i] = byte(i + 2)
	}
	protected, err := EncryptType2(string(userKey), StretchMasterKey(mk))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptUserKey(protected, mk)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(userKey) {
		t.Fatalf("user key mismatch")
	}
}

func TestNormalizeVaultURL(t *testing.T) {
	got := normalizeVaultURL("https://pw.example/#/")
	if got != "https://pw.example" {
		t.Fatalf("got %s", got)
	}
	if normalizeVaultURL("https://pw.example/identity/") != "https://pw.example" {
		t.Fatalf("identity suffix: %s", normalizeVaultURL("https://pw.example/identity/"))
	}
}
