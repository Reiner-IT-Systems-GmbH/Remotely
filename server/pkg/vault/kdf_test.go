package vault

import (
	"encoding/base64"
	"testing"
)

func TestDecryptType2RoundTrip(t *testing.T) {
	key := make([]byte, 64)
	for i := range key {
		key[i] = byte(i)
	}
	enc, err := EncryptType2("secret", key)
	if err != nil {
		t.Fatal(err)
	}
	es, err := ParseEncString(enc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecryptType2(es.Data, key)
	if err != nil || got != "secret" {
		t.Fatalf("got %q %v", got, err)
	}
	_, err = DecryptType2("aW52YWxpZA==|Y3BoZXI=|bWFj", key)
	if err == nil {
		t.Fatal("expected decrypt error for invalid data")
	}
}

func TestBitwardenMasterKeyPBKDF2(t *testing.T) {
	pre := &preloginResponse{
		Kdf: 0, KdfIterations: 10000,
		Salt: encodeSalt("test_key"),
	}
	mk, err := DeriveMasterKey("67t9b5g67$%Dh89n", pre)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81,
		138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
	}
	if string(mk) != string(want) {
		t.Fatalf("master key mismatch: %v", mk)
	}
}

func TestBitwardenPasswordHashPBKDF2(t *testing.T) {
	for _, email := range []string{"test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"} {
		pre := &preloginResponse{Kdf: 0, KdfIterations: 100000}
		pre.applyEmailSalt(email)
		got, err := HashPassword("asdfasdf", pre)
		if err != nil {
			t.Fatal(err)
		}
		const want = "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw="
		if got != want {
			t.Fatalf("email %q: got %s", email, got)
		}
	}
}

func encodeSalt(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func TestPBKDF2Deterministic(t *testing.T) {
	salt := []byte("testsalt")
	k1, err := PBKDF2SHA256("password", salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := PBKDF2SHA256("password", salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1) != string(k2) {
		t.Fatal("pbkdf2 not deterministic")
	}
}
