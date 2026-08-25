package vault

import "testing"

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
