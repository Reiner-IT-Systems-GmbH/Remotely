package rdp

import "testing"

func TestValidateCred(t *testing.T) {
	if err := ValidateCred(Credentials{}); err == nil {
		t.Fatal("expected error for empty host")
	}
	if err := ValidateCred(Credentials{Host: "10.0.0.1"}); err != nil {
		t.Fatal(err)
	}
}
