package rdp

import (
	"context"
	"fmt"
)

type Credentials struct {
	Host     string
	Port     int
	Username string
	Password string
	Domain   string
}

type Launcher interface {
	Connect(ctx context.Context, cred Credentials) error
}

func NewLauncher() Launcher {
	return platformLauncher()
}

// Connect orchestrates RDP launch with credentials never in argv.
func Connect(ctx context.Context, cred Credentials) error {
	return NewLauncher().Connect(ctx, cred)
}

func ValidateCred(c Credentials) error {
	if c.Host == "" {
		return fmt.Errorf("host required")
	}
	if c.Port == 0 {
		c.Port = 3389
	}
	return nil
}
