package auth

import "testing"

func TestRedact(t *testing.T) {
	if Redact("ab") != "****" {
		t.Fatal("short redact")
	}
	if Redact("secret123") == "secret123" {
		t.Fatal("expected redaction")
	}
}
