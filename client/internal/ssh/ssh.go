package ssh

import (
	"context"
	"fmt"
)

type Credentials struct {
	Host     string
	Port     int
	Username string
	Password string
}

type Launcher interface {
	Connect(ctx context.Context, cred Credentials) error
}

func NewLauncher() Launcher {
	return platformLauncher()
}

func Connect(ctx context.Context, cred Credentials) error {
	return NewLauncher().Connect(ctx, cred)
}

func ValidateCred(c Credentials) error {
	if c.Host == "" {
		return fmt.Errorf("host required")
	}
	if c.Port == 0 {
		c.Port = 22
	}
	return nil
}

func destination(c Credentials) string {
	if c.Username == "" {
		return c.Host
	}
	return c.Username + "@" + c.Host
}

func sshPort(c Credentials) int {
	if c.Port == 0 {
		return 22
	}
	return c.Port
}

func safeSSHDest(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' || r == '@' || r == ':' || r == '[' || r == ']' {
			continue
		}
		return false
	}
	return true
}
