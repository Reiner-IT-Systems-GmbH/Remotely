package vault

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestUnlockFromSnapshot(t *testing.T) {
	password := "master-pass"
	salt := base64.StdEncoding.EncodeToString([]byte("vault-salt-bytes"))
	pre := &preloginResponse{Kdf: 0, KdfIterations: 1000, Salt: salt}
	mk, err := DeriveMasterKey(password, pre)
	if err != nil {
		t.Fatal(err)
	}
	stretched := StretchMasterKey(mk)
	userKey := make([]byte, 64)
	for i := range userKey {
		userKey[i] = byte(i + 5)
	}
	protected, err := EncryptType2(string(userKey), stretched)
	if err != nil {
		t.Fatal(err)
	}
	ciphers, err := json.Marshal([]Cipher{{ID: "p1", Type: 1, Name: mustEnc(t, userKey, "VPN Prod")}})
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
	if !c.Unlocked() {
		t.Fatal("expected unlocked")
	}
	if hit := c.FindPersonalByName("VPN Prod"); hit == nil || hit.ID != "p1" {
		t.Fatalf("missing login: %+v", hit)
	}
	exported, err := c.ExportSnapshot()
	if err != nil || exported.ProtectedKey != protected || exported.Email != "u@test" {
		t.Fatalf("export: %+v %v", exported, err)
	}
	other := NewClient("")
	if err := other.UnlockFromSnapshot(snap, "wrong"); err == nil {
		t.Fatal("expected wrong password error")
	}
	if other.Unlocked() {
		t.Fatal("wrong password must not unlock")
	}
}
