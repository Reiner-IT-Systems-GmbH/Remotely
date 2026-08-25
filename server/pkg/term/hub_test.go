package term

import "testing"

func TestOpenSSHRequiresHost(t *testing.T) {
	h := NewHub()
	if _, err := h.OpenSSH(Credentials{Username: "root"}); err == nil {
		t.Fatal("expected host error")
	}
	if _, err := h.OpenSSH(Credentials{Host: "127.0.0.1"}); err == nil {
		t.Fatal("expected username error")
	}
}
