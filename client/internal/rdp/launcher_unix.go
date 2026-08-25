//go:build linux || darwin

package rdp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

type unixLauncher struct{}

func platformLauncher() Launcher { return &unixLauncher{} }

func (p *unixLauncher) Connect(ctx context.Context, cred Credentials) error {
	if err := ValidateCred(cred); err != nil {
		return err
	}
	// xfreerdp /from-stdin — password via stdin, never /p: or argv
	args := []string{
		fmt.Sprintf("/v:%s:%d", cred.Host, cred.Port),
		fmt.Sprintf("/u:%s", cred.Username),
		"/from-stdin",
		"/cert:ignore",
	}
	if cred.Domain != "" {
		args = append(args, "/d:"+cred.Domain)
	}
	cmd := exec.CommandContext(ctx, "xfreerdp", args...)
	cmd.Stdin = strings.NewReader(cred.Password + "\n")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
