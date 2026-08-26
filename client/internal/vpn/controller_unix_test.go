//go:build linux || darwin

package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnixShellJoin(t *testing.T) {
	got := unixShellJoin("/opt/homebrew/bin/wg-quick", "up", "/tmp/foo bar.conf")
	want := `'/opt/homebrew/bin/wg-quick' 'up' '/tmp/foo bar.conf'`
	if got != want {
		t.Fatalf("got %s", got)
	}
}

func TestDarwinAdminScript(t *testing.T) {
	got := darwinAdminScript("/opt/homebrew/bin/wg-quick", "up", "/opt/homebrew/etc/wireguard/site.conf")
	if !strings.Contains(got, "with administrator privileges") {
		t.Fatalf("missing elevation: %s", got)
	}
	if strings.Contains(got, "pkexec") {
		t.Fatalf("macOS must not use pkexec: %s", got)
	}
	if !strings.Contains(got, "/opt/homebrew/bin") {
		t.Fatalf("missing homebrew PATH/binary: %s", got)
	}
}

func TestLookToolFindsHomebrewWgQuick(t *testing.T) {
	if _, err := os.Stat("/opt/homebrew/bin/wg-quick"); err != nil {
		t.Skip("wg-quick not in homebrew prefix")
	}
	p, err := lookTool("wg-quick")
	if err != nil {
		t.Fatal(err)
	}
	if p != "/opt/homebrew/bin/wg-quick" && !strings.HasSuffix(p, "/wg-quick") {
		t.Fatalf("got %s", p)
	}
}

func TestWireGuardInterface(t *testing.T) {
	if g := wireGuardInterface(`C:\vpn\AVB.conf`); g != "AVB" {
		t.Fatalf("got %s", g)
	}
	if g := wireGuardInterface("AVB"); g != "AVB" {
		t.Fatalf("got %s", g)
	}
}

func TestResolveWireGuardArgMissing(t *testing.T) {
	_, err := resolveWireGuardArg("definitely-missing-tunnel-xyz")
	if err == nil || !strings.Contains(err.Error(), "no WireGuard config") {
		t.Fatalf("err=%v", err)
	}
}

func TestResolveWireGuardArgFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "site.conf")
	if err := os.WriteFile(p, []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveWireGuardArg(p)
	if err != nil || got != p {
		t.Fatalf("got %s %v", got, err)
	}
}

func TestSafeIface(t *testing.T) {
	if g := safeIface("#10091 AVB"); g != "10091AVB" {
		t.Fatalf("got %s", g)
	}
}

func TestWriteEphemeralConf(t *testing.T) {
	tunnelsDirOverride = t.TempDir()
	t.Cleanup(func() { tunnelsDirOverride = "" })
	path, err := writeEphemeralConf(Config{
		ConfigPath:    "AVB",
		PrivateKey:    "priv",
		PeerPublicKey: "pub",
		Addresses:     []string{"10.0.0.2/32"},
		Endpoint:      "vpn.example:51820",
		AllowedIPs:    []string{"0.0.0.0/0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "PrivateKey = priv") || !strings.Contains(s, "Endpoint = vpn.example:51820") {
		t.Fatalf("%s", s)
	}
}

func TestMaterializeFromConfigText(t *testing.T) {
	tunnelsDirOverride = t.TempDir()
	t.Cleanup(func() { tunnelsDirOverride = "" })
	cfg := &Config{
		Provider:   "wireguard",
		ConfigPath: "site",
		ConfigText: "[Interface]\nPrivateKey = pasted\n\n[Peer]\nPublicKey = peer\n",
	}
	if err := materializeWireGuard(cfg); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(cfg.confFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "PrivateKey = pasted") {
		t.Fatalf("%s", b)
	}
}

func TestMaterializeRequiresConfOrKeys(t *testing.T) {
	err := materializeWireGuard(&Config{ConfigPath: "definitely-missing-tunnel-xyz"})
	if err == nil || !strings.Contains(err.Error(), "no WireGuard config") {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(err.Error(), "private key") {
		t.Fatalf("want private-key hint: %v", err)
	}
}

func TestLookToolMissingMessage(t *testing.T) {
	_, err := lookTool("definitely-not-a-vpn-binary-xyz")
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err=%v", err)
	}
}
