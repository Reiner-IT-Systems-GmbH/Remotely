//go:build linux || darwin

package ssh

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
)

type unixLauncher struct{}

func platformLauncher() Launcher { return &unixLauncher{} }

func (p *unixLauncher) Connect(ctx context.Context, cred Credentials) error {
	if err := ValidateCred(cred); err != nil {
		return err
	}
	port := sshPort(cred)
	dest := destination(cred)
	args := []string{"-p", strconv.Itoa(port), dest}

	if runtime.GOOS == "darwin" {
		if !safeSSHDest(dest) {
			return fmt.Errorf("invalid ssh destination")
		}
		script := fmt.Sprintf(`tell application "Terminal" to do script "ssh -p %d %s"`, port, dest)
		cmd := exec.CommandContext(ctx, "osascript", "-e", script)
		return cmd.Start()
	}

	if term := firstExisting("x-terminal-emulator", "gnome-terminal", "konsole", "xterm"); term != "" {
		cmd := exec.CommandContext(ctx, term, append([]string{"-e", "ssh"}, args...)...)
		return cmd.Start()
	}

	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Start()
}

func firstExisting(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}
