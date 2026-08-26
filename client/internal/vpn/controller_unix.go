//go:build linux || darwin

package vpn

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type unixController struct{}

func newPlatformController() Controller { return &unixController{} }

func (c *unixController) Up(ctx context.Context, cfg *Config) error {
	switch cfg.Provider {
	case "wireguard", "":
		if err := materializeWireGuard(cfg); err != nil {
			return err
		}
		return runElevated(ctx, "wg-quick", "up", cfg.confFile)
	case "openvpn":
		path := cfg.ConfigPath
		if strings.TrimSpace(cfg.ConfigText) != "" {
			p, err := writeTunnelConf(*cfg, cfg.ConfigText)
			if err != nil {
				return err
			}
			path = p
			cfg.confFile = p
		}
		return runElevated(ctx, "openvpn", "--config", path, "--daemon")
	default:
		return fmt.Errorf("unsupported provider %s", cfg.Provider)
	}
}

func (c *unixController) Down(ctx context.Context, cfg Config) error {
	switch cfg.Provider {
	case "wireguard", "":
		arg := cfg.confFile
		if arg == "" {
			var err error
			arg, err = resolveWireGuardArg(cfg.ConfigPath)
			if err != nil {
				return err
			}
		}
		return runElevated(ctx, "wg-quick", "down", arg)
	case "openvpn":
		return runElevated(ctx, "killall", "openvpn")
	default:
		return fmt.Errorf("unsupported provider %s", cfg.Provider)
	}
}

func (c *unixController) Status(ctx context.Context, cfg Config) (bool, error) {
	bin, err := lookTool("wg")
	if err != nil {
		return false, err
	}
	err = exec.CommandContext(ctx, bin, "show").Run()
	return err == nil, nil
}

func runElevated(ctx context.Context, tool string, args ...string) error {
	bin, err := lookTool(tool)
	if err != nil {
		return err
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		cmd = exec.CommandContext(ctx, "osascript", "-e", darwinAdminScript(bin, args...))
	} else {
		cmd = linuxElevateCmd(ctx, bin, args...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func lookTool(name string) (string, error) {
	var dirs []string
	dirs = append(dirs, "/opt/homebrew/bin", "/opt/homebrew/opt/wireguard-tools/bin")
	dirs = append(dirs, "/usr/local/bin", "/usr/local/opt/wireguard-tools/bin", "/usr/bin")
	if p := brewBin(name); p != "" {
		dirs = append([]string{p}, dirs...)
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		p := dir
		if !strings.HasSuffix(dir, name) {
			p = filepath.Join(dir, name)
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	switch name {
	case "wg-quick", "wg":
		return "", fmt.Errorf("%s not found (looked in Homebrew /opt/homebrew/bin and brew --prefix wireguard-tools). Install with: brew install wireguard-tools", name)
	case "openvpn":
		return "", fmt.Errorf("openvpn not found — on macOS install with: brew install openvpn")
	default:
		return "", fmt.Errorf("%s not found in PATH", name)
	}
}

func brewBin(name string) string {
	for _, brew := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if _, err := os.Stat(brew); err != nil {
			continue
		}
		out, err := exec.Command(brew, "--prefix", "wireguard-tools").Output()
		if err != nil {
			continue
		}
		p := filepath.Join(strings.TrimSpace(string(out)), "bin", name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func linuxElevateCmd(ctx context.Context, bin string, args ...string) *exec.Cmd {
	argv := append([]string{bin}, args...)
	if pk, err := exec.LookPath("pkexec"); err == nil {
		return exec.CommandContext(ctx, pk, argv...)
	}
	if sudo, err := exec.LookPath("sudo"); err == nil {
		return exec.CommandContext(ctx, sudo, argv...)
	}
	return exec.CommandContext(ctx, bin, args...)
}

func darwinAdminScript(bin string, args ...string) string {
	body := "export PATH='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin'; " + unixShellJoin(append([]string{bin}, args...)...)
	return "do shell script " + appleScriptQuote(body) + " with administrator privileges"
}

func unixShellJoin(parts ...string) string {
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = "'" + strings.ReplaceAll(p, "'", `'"'"'`) + "'"
	}
	return strings.Join(quoted, " ")
}

func appleScriptQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func wireGuardInterface(raw string) string {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
	return strings.TrimSuffix(filepath.Base(raw), ".conf")
}

func wireGuardConfDirs() []string {
	dirs := []string{appTunnelsDir(), "/opt/homebrew/etc/wireguard", "/usr/local/etc/wireguard", "/etc/wireguard"}
	if home, err := os.UserHomeDir(); err == nil {
		dirs = append(dirs,
			filepath.Join(home, ".config", "wireguard"),
			filepath.Join(home, "Library", "Application Support", "WireGuard"),
		)
	}
	return dirs
}

var tunnelsDirOverride string

func appTunnelsDir() string {
	if tunnelsDirOverride != "" {
		return tunnelsDirOverride
	}
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "remotely", "tunnels")
}

func resolveWireGuardArg(raw string) (string, error) {
	name := wireGuardInterface(raw)
	if name == "" || name == "." || name == "/" {
		return "", fmt.Errorf("VPN config name is empty")
	}
	if filepath.IsAbs(strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))) {
		p := strings.TrimSpace(strings.ReplaceAll(raw, `\`, "/"))
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	conf := name + ".conf"
	var tried []string
	for _, dir := range wireGuardConfDirs() {
		p := filepath.Join(dir, conf)
		tried = append(tried, p)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("no WireGuard config %s (searched %s). Drop %s into %s, or Connect will write one there when the catalog has a private key",
		conf, strings.Join(tried, ", "), conf, appTunnelsDir())
}

func materializeWireGuard(cfg *Config) error {
	if text := strings.TrimSpace(cfg.ConfigText); text != "" {
		p, err := writeTunnelConf(*cfg, text)
		if err != nil {
			return err
		}
		cfg.confFile = p
		return nil
	}
	if p, err := resolveWireGuardArg(cfg.ConfigPath); err == nil {
		cfg.confFile = p
		return nil
	} else if cfg.PrivateKey != "" && cfg.PeerPublicKey != "" {
		p, err := writeEphemeralConf(*cfg)
		if err != nil {
			return err
		}
		cfg.confFile = p
		cfg.ephemeral = true
		return nil
	} else {
		return fmt.Errorf("%w; connection exports usually omit the private key, so a .conf file is required", err)
	}
}

func writeTunnelConf(cfg Config, body string) (string, error) {
	body = strings.TrimSpace(body)
	if body == "" {
		return "", fmt.Errorf("empty VPN config")
	}
	if err := os.MkdirAll(appTunnelsDir(), 0o700); err != nil {
		return "", err
	}
	name := safeIface(cfg.ConfigPath)
	if name == "" {
		name = safeIface(cfg.Name)
	}
	if name == "" {
		name = "remotely"
	}
	ext := ".conf"
	if strings.EqualFold(cfg.Provider, "openvpn") {
		ext = ".ovpn"
	}
	path := filepath.Join(appTunnelsDir(), name+ext)
	if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func writeEphemeralConf(cfg Config) (string, error) {
	if err := os.MkdirAll(appTunnelsDir(), 0o700); err != nil {
		return "", err
	}
	name := safeIface(cfg.ConfigPath)
	if name == "" {
		name = safeIface(cfg.Name)
	}
	if name == "" {
		name = "remotely"
	}
	path := filepath.Join(appTunnelsDir(), name+".conf")
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(cfg.PrivateKey))
	if len(cfg.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(cfg.Addresses, ", "))
	}
	if len(cfg.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(cfg.DNS, ", "))
	}
	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(cfg.PeerPublicKey))
	if cfg.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", strings.TrimSpace(cfg.PresharedKey))
	}
	if len(cfg.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(cfg.AllowedIPs, ", "))
	}
	if cfg.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", cfg.Endpoint)
	}
	ka := cfg.Keepalive
	if ka == 0 {
		ka = 25
	}
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", ka)
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func safeIface(raw string) string {
	name := wireGuardInterface(raw)
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) > 15 {
		s = s[:15]
	}
	return s
}
