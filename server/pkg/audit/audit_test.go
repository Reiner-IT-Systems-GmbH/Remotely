package audit

import (
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestRedactSecrets(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"user logged in", "user logged in"},
		{"password=supersecret", "[REDACTED]"},
		{"token=abc123", "[REDACTED]"},
	}
	for _, c := range cases {
		if got := RedactSecrets(c.in); got != c.want {
			t.Errorf("RedactSecrets(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestHashEventChained(t *testing.T) {
	e1 := &models.AuditEvent{PrevHash: "", ActorID: "u1", Action: "login", Target: "self", Details: "ok"}
	e1.Hash = HashEvent(e1)
	e2 := &models.AuditEvent{PrevHash: e1.Hash, ActorID: "u1", Action: "view", Target: "item/1", Details: "ok"}
	e2.Hash = HashEvent(e2)
	if e1.Hash == e2.Hash {
		t.Fatal("hashes should differ")
	}
	if e2.PrevHash != e1.Hash {
		t.Fatal("chain broken")
	}
}
