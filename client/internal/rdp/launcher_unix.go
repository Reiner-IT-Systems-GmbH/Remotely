//go:build linux || darwin

package rdp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

type unixLauncher struct{}

func platformLauncher() Launcher { return &unixLauncher{} }

func (p *unixLauncher) Connect(ctx context.Context, cred Credentials) error {
	if err := ValidateCred(cred); err != nil {
		return err
	}
	bin, err := lookClient()
	if err != nil {
		return err
	}
	// Password via stdin only — never /p: or argv.
	args := []string{
		fmt.Sprintf("/v:%s:%d", cred.Host, cred.Port),
		fmt.Sprintf("/u:%s", cred.Username),
		"/from-stdin:force",
		"/cert:ignore",
		"+clipboard",
	}
	if cred.Domain != "" {
		args = append(args, "/d:"+cred.Domain)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Do not use CommandContext: the Wails call context is cancelled when
	// ConnectItem returns, which would kill the RDP window.
	cmd := exec.Command(bin, args...)
	cmd.Stdin = strings.NewReader(cred.Password + "\n")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}

// extraLookupDirs, when non-nil, replaces the default search dirs (tests).
var extraLookupDirs []string

func clientNames() []string {
	// FreeRDP 3.31 ships sdl-freerdp (SDL3) via Homebrew; some distros use sdl3-freerdp / *-3.
	sdl := []string{
		"sdl-freerdp",
		"sdl3-freerdp",
		"sdl3-freerdp3",
		"sdl-freerdp3",
		"sdl2-freerdp",
	}
	x11 := []string{"xfreerdp3", "xfreerdp", "wlfreerdp"}
	if runtime.GOOS == "darwin" {
		// SDL is native on macOS; xfreerdp needs XQuartz.
		return append(sdl, x11...)
	}
	return append(append([]string{"xfreerdp3"}, sdl...), "xfreerdp", "wlfreerdp")
}

func lookClient() (string, error) {
	if override := strings.TrimSpace(os.Getenv("REMOTELY_RDP_CLIENT")); override != "" {
		if p, err := exec.LookPath(override); err == nil {
			return p, nil
		}
		if st, err := os.Stat(override); err == nil && !st.IsDir() {
			return override, nil
		}
		return "", fmt.Errorf("REMOTELY_RDP_CLIENT=%s not found", override)
	}
	names := clientNames()
	for _, name := range names {
		for _, dir := range lookupDirs() {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p, nil
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("FreeRDP 3 not found (tried %s). Install the latest client with: brew install freerdp", strings.Join(names, ", "))
}

func lookupDirs() []string {
	if extraLookupDirs != nil {
		return extraLookupDirs
	}
	var dirs []string
	if p := brewPrefixBin("freerdp"); p != "" {
		dirs = append(dirs, p)
	}
	dirs = append(dirs, "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin")
	return dirs
}

func brewPrefixBin(formula string) string {
	for _, brew := range []string{"/opt/homebrew/bin/brew", "/usr/local/bin/brew"} {
		if _, err := os.Stat(brew); err != nil {
			continue
		}
		out, err := exec.Command(brew, "--prefix", formula).Output()
		if err != nil {
			continue
		}
		return filepath.Join(strings.TrimSpace(string(out)), "bin")
	}
	return ""
}
