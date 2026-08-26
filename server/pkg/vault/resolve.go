package vault

import (
	"encoding/json"
	"fmt"
	"strings"
)

type credSettings struct {
	Mode        string `json:"credential_mode"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	VaultSearch string `json:"vault_search"`
}

func parseCredSettings(settings json.RawMessage) credSettings {
	var raw credSettings
	_ = json.Unmarshal(settings, &raw)
	return raw
}

// InferCredentialMode returns linked, static, or search from saved fields.
func InferCredentialMode(settings json.RawMessage, cipherID *string) string {
	raw := parseCredSettings(settings)
	switch strings.ToLower(strings.TrimSpace(raw.Mode)) {
	case CredModeLinked, CredModeStatic, CredModeSearch:
		return strings.ToLower(strings.TrimSpace(raw.Mode))
	}
	if cipherID != nil && strings.TrimSpace(*cipherID) != "" {
		return CredModeLinked
	}
	if strings.TrimSpace(raw.VaultSearch) != "" {
		return CredModeSearch
	}
	if strings.TrimSpace(raw.Username) != "" {
		return CredModeStatic
	}
	return CredModeSearch
}

// ResolveLogin loads username/password for an RDP/SSH item.
// Linked and search look in both Private and Shared vault logins.
func ResolveLogin(c *Client, settings json.RawMessage, cipherID *string, itemName string) (user, pass string, err error) {
	raw := parseCredSettings(settings)
	mode := InferCredentialMode(settings, cipherID)
	switch mode {
	case CredModeStatic:
		user = strings.TrimSpace(raw.Username)
		if user == "" {
			return "", "", fmt.Errorf("set a username (static credentials)")
		}
		return user, raw.Password, nil
	case CredModeLinked:
		if c == nil || !c.Unlocked() {
			return "", "", fmt.Errorf("unlock the vault to use the linked login")
		}
		id := ""
		if cipherID != nil {
			id = strings.TrimSpace(*cipherID)
		}
		if id == "" {
			return "", "", fmt.Errorf("link a vault login from Private or Shared")
		}
		return c.DecryptLogin(id)
	default:
		q := strings.TrimSpace(raw.VaultSearch)
		if q == "" {
			q = strings.TrimSpace(itemName)
		}
		if q == "" {
			return "", "", fmt.Errorf("set a vault search name, link a login, or use static username")
		}
		if c == nil || !c.Unlocked() {
			return "", "", fmt.Errorf("unlock the vault to search for %s", q)
		}
		hit := c.FindLoginByName(q)
		if hit == nil {
			return "", "", fmt.Errorf("no vault login matching %q (searched Private and Shared)", q)
		}
		return c.DecryptLogin(hit.ID)
	}
}
