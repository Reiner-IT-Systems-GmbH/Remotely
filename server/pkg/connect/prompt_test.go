package connect

import (
	"context"
	"errors"
	"testing"
)

func TestMergeLoginPrefersPrompt(t *testing.T) {
	user, pass := MergeLogin("stored", "old", "typed", "new")
	if user != "typed" || pass != "new" {
		t.Fatalf("%s %s", user, pass)
	}
	user, pass = MergeLogin("stored", "", "", "")
	if user != "stored" || pass != "" {
		t.Fatalf("keep stored user %s %q", user, pass)
	}
	if !PasswordLoginMissing("admin", "") || !PasswordLoginMissing("", "x") {
		t.Fatal("expected missing")
	}
	if PasswordLoginMissing("admin", "x") {
		t.Fatal("complete login")
	}
}

func TestNeedCredentialsRoundTrip(t *testing.T) {
	err := &NeedCredentialsError{ItemID: "i", Kind: "rdp", Host: "10.0.0.1", Username: "a"}
	got := AsNeedCredentials(err)
	if got == nil || got.Host != "10.0.0.1" {
		t.Fatalf("%v", got)
	}
	if AsNeedCredentials(errors.New("nope")) != nil {
		t.Fatal("wrong type")
	}
	ctx := WithPrompt(context.Background(), Prompt{Username: "u", Password: "p"})
	p := PromptFrom(ctx)
	if p.Username != "u" || p.Password != "p" {
		t.Fatalf("%+v", p)
	}
}
