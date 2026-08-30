package rdp

import (
	"context"
	"fmt"
	"strings"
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
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("host required")
	}
	if strings.TrimSpace(c.Username) == "" {
		return fmt.Errorf("RDP username is empty — link a vault login or set static credentials")
	}
	if c.Password == "" {
		return fmt.Errorf("RDP password is empty — RDM import skips encrypted passwords. Unlock the vault or paste the password on the credential")
	}
	return nil
}

func splitUserDomain(raw, domain string) (user, dom string) {
	user = strings.TrimSpace(raw)
	dom = strings.TrimSpace(domain)
	if i := strings.Index(user, `\`); i > 0 && dom == "" {
		return user[i+1:], user[:i]
	}
	return user, dom
}

func unixClientArgs(cred Credentials) []string {
	port := cred.Port
	if port == 0 {
		port = 3389
	}
	user, domain := splitUserDomain(cred.Username, cred.Domain)
	args := []string{
		fmt.Sprintf("/v:%s:%d", cred.Host, port),
		fmt.Sprintf("/u:%s", user),
		"/from-stdin",
		"/cert:ignore",
		"+dynamic-resolution",
		"+clipboard",
	}
	args = append(args, sessionSizeArgs()...)
	if domain != "" {
		args = append(args, "/d:"+domain)
	}
	return args
}
