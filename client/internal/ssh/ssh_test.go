package ssh

import "testing"

func TestValidateCred(t *testing.T) {
	if err := ValidateCred(Credentials{}); err == nil {
		t.Fatal("expected error for empty host")
	}
	if err := ValidateCred(Credentials{Host: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}

func TestDestination(t *testing.T) {
	if got := destination(Credentials{Host: "box", Username: "root"}); got != "root@box" {
		t.Fatalf("got %s", got)
	}
	if !safeSSHDest("root@box") || safeSSHDest("root@box; rm -rf /") {
		t.Fatal("destination sanitizer failed")
	}
}
