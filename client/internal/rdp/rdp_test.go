package rdp

import (
	"strings"
	"testing"
)

func TestValidateCred(t *testing.T) {
	if err := ValidateCred(Credentials{}); err == nil {
		t.Fatal("expected error for empty host")
	}
	if err := ValidateCred(Credentials{Host: "10.0.0.1"}); err == nil {
		t.Fatal("expected error for empty username")
	}
	if err := ValidateCred(Credentials{Host: "10.0.0.1", Username: "admin"}); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("expected empty-password error, got %v", err)
	}
	if err := ValidateCred(Credentials{Host: "10.0.0.1", Username: "admin", Password: "x"}); err != nil {
		t.Fatal(err)
	}
}

func TestUnixClientArgsNoForcePrompt(t *testing.T) {
	prev := probeScreen
	probeScreen = func() screenInfo { return screenInfo{Width: 1728, Height: 1084, Scale: 2} }
	t.Cleanup(func() { probeScreen = prev })

	args := unixClientArgs(Credentials{Host: "10.1.1.1", Username: `CONTOSO\jane`, Password: "x"})
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "/from-stdin:force") {
		t.Fatal("force prompts on a TTY and breaks NLA in the desktop app")
	}
	if !strings.Contains(joined, "/from-stdin") || !strings.Contains(joined, "/v:10.1.1.1:3389") {
		t.Fatalf("args %v", args)
	}
	if !strings.Contains(joined, "/u:jane") || !strings.Contains(joined, "/d:CONTOSO") {
		t.Fatalf("domain not split: %v", args)
	}
	if !strings.Contains(joined, "/size:1728x1084") || !strings.Contains(joined, "+dynamic-resolution") {
		t.Fatalf("session must use logical points, not Retina pixels: %v", args)
	}
	if strings.Contains(joined, "/size:100%") || strings.Contains(joined, "/scale:180") {
		t.Fatal("100% + scale doubles up when we already have point size")
	}
}

func TestSessionSizeHiDPIFallback(t *testing.T) {
	prev := probeScreen
	probeScreen = func() screenInfo { return screenInfo{Scale: 2} }
	t.Cleanup(func() { probeScreen = prev })
	joined := strings.Join(sessionSizeArgs(), " ")
	if !strings.Contains(joined, "/size:100%") || !strings.Contains(joined, "/scale:180") {
		t.Fatalf("Retina without a probe must scale Windows UI: %s", joined)
	}
}

func TestParseScreenProbe(t *testing.T) {
	got, ok := parseScreenProbe("w=1728 h=1084 scale=2\n")
	if !ok || got.Width != 1728 || got.Height != 1084 || got.Scale != 2 {
		t.Fatalf("%+v %v", got, ok)
	}
}
