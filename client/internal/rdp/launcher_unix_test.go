//go:build linux || darwin

package rdp

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestClientNamesPrefersSDLOnDarwin(t *testing.T) {
	names := clientNames()
	if len(names) == 0 {
		t.Fatal("empty")
	}
	if runtime.GOOS == "darwin" && names[0] != "sdl-freerdp" {
		t.Fatalf("macOS should prefer sdl-freerdp, got %s", names[0])
	}
	joined := strings.Join(names, " ")
	if !strings.Contains(joined, "xfreerdp") {
		t.Fatalf("missing xfreerdp fallback: %s", joined)
	}
}

func TestLookClientFindsPreferredBinary(t *testing.T) {
	dir := t.TempDir()
	writeFake(t, dir, "xfreerdp")
	writeFake(t, dir, "sdl-freerdp")
	extraLookupDirs = []string{dir}
	t.Cleanup(func() { extraLookupDirs = nil })
	t.Setenv("REMOTELY_RDP_CLIENT", "")
	t.Setenv("PATH", dir)

	got, err := lookClient()
	if err != nil {
		t.Fatal(err)
	}
	wantName := "sdl-freerdp"
	if runtime.GOOS != "darwin" {
		wantName = "xfreerdp3"
		writeFake(t, dir, "xfreerdp3")
		got, err = lookClient()
		if err != nil {
			t.Fatal(err)
		}
	}
	if filepath.Base(got) != wantName {
		t.Fatalf("got %s want %s", got, wantName)
	}
}

func TestLookClientFindsHomebrew(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("homebrew path")
	}
	if _, err := os.Stat("/opt/homebrew/bin/sdl-freerdp"); err != nil {
		t.Skip("sdl-freerdp not installed")
	}
	extraLookupDirs = nil
	t.Setenv("REMOTELY_RDP_CLIENT", "")
	got, err := lookClient()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "freerdp") {
		t.Fatalf("got %s", got)
	}
}

func TestLookClientOverride(t *testing.T) {
	dir := t.TempDir()
	p := writeFake(t, dir, "custom-rdp")
	t.Setenv("REMOTELY_RDP_CLIENT", p)
	got, err := lookClient()
	if err != nil {
		t.Fatal(err)
	}
	if got != p {
		t.Fatalf("got %s", got)
	}
}

func TestLookClientMissingMessage(t *testing.T) {
	extraLookupDirs = []string{t.TempDir()}
	t.Cleanup(func() { extraLookupDirs = nil })
	t.Setenv("REMOTELY_RDP_CLIENT", "")
	t.Setenv("PATH", "/nonexistent")

	_, err := lookClient()
	if err == nil || !strings.Contains(err.Error(), "brew install freerdp") {
		t.Fatalf("err=%v", err)
	}
}

func writeFake(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}
