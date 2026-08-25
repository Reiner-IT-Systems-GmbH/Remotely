package log

import "testing"

func TestRedactPassword(t *testing.T) {
	in := "login failed password: hunter2 for user admin"
	out := Redact(in)
	if out == in {
		t.Fatalf("expected redaction, got %q", out)
	}
	if contains(out, "hunter2") {
		t.Fatalf("password leaked: %q", out)
	}
}

func TestRedactBearer(t *testing.T) {
	in := "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc"
	out := Redact(in)
	if contains(out, "eyJhbGci") {
		t.Fatalf("token leaked: %q", out)
	}
}

func TestRedactMasterPassword(t *testing.T) {
	in := "vault unlock master_password=supersecret123"
	out := Redact(in)
	if contains(out, "supersecret123") {
		t.Fatalf("master password leaked: %q", out)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		(len(s) > 0 && findSub(s, sub)))
}

func findSub(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
