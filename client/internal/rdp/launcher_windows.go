//go:build windows

package rdp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

type winLauncher struct{}

func platformLauncher() Launcher { return &winLauncher{} }

var (
	advapi32   = syscall.NewLazyDLL("advapi32.dll")
	credWriteW = advapi32.NewProc("CredWriteW")
)

type cred struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

func (p *winLauncher) Connect(ctx context.Context, cred Credentials) error {
	if err := ValidateCred(cred); err != nil {
		return err
	}
	target := fmt.Sprintf("TERMSRV/%s", cred.Host)
	if err := writeCred(target, cred.Username, cred.Password); err != nil {
		return err
	}
	defer deleteCred(target)

	tmp, err := os.CreateTemp("", "remotely-*.rdp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	content := fmt.Sprintf("full address:s:%s:%d\nusername:s:%s\nprompt for credentials:i:0\nscreen mode id:i:2\nsmart sizing:i:1\n",
		cred.Host, cred.Port, cred.Username)
	if _, err := tmp.WriteString(content); err != nil {
		return err
	}
	tmp.Close()

	cmd := exec.CommandContext(ctx, "mstsc", tmp.Name())
	return cmd.Run()
}

func writeCred(target, user, pass string) error {
	tn, _ := syscall.UTF16PtrFromString(target)
	un, _ := syscall.UTF16PtrFromString(user)
	pb := []byte(pass)
	c := cred{
		Type:               1,
		TargetName:         tn,
		CredentialBlobSize: uint32(len(pb)),
		CredentialBlob:     &pb[0],
		Persist:            2,
		UserName:           un,
	}
	r, _, err := credWriteW.Call(uintptr(unsafe.Pointer(&c)), 0)
	if r == 0 {
		return err
	}
	return nil
}

func deleteCred(target string) {
	// CredDeleteW stub — best-effort cleanup
	_ = filepath.Clean(target)
}
