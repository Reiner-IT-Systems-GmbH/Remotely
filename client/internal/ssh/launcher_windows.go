//go:build windows

package ssh

import (
	"context"
	"os/exec"
	"strconv"
	"syscall"
)

type winLauncher struct{}

func platformLauncher() Launcher { return &winLauncher{} }

func (p *winLauncher) Connect(ctx context.Context, cred Credentials) error {
	if err := ValidateCred(cred); err != nil {
		return err
	}
	args := []string{"-p", strconv.Itoa(sshPort(cred)), destination(cred)}
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x00000010} // CREATE_NEW_CONSOLE
	return cmd.Start()
}
