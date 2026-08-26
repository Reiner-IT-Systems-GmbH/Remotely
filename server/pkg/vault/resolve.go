package vault

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/rhw/remotely/server/pkg/models"
)

type credSettings struct {
	Mode        string `json:"credential_mode"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	PrivateKey  string `json:"private_key"`
	PublicKey   string `json:"public_key"`
	Passphrase  string `json:"passphrase"`
	VaultSearch string `json:"vault_search"`
}

// Secret is a resolved username/password and/or SSH key.
type Secret struct {
	Username   string
	Password   string
	PrivateKey string
	PublicKey  string
	Passphrase string
}

func (s Secret) Empty() bool {
	return strings.TrimSpace(s.Username) == "" && strings.TrimSpace(s.Password) == "" && strings.TrimSpace(s.PrivateKey) == ""
}

func parseCredSettings(settings json.RawMessage) credSettings {
	var raw credSettings
	_ = json.Unmarshal(settings, &raw)
	return raw
}

func SecretFromSettings(settings json.RawMessage) Secret {
	raw := parseCredSettings(settings)
	return Secret{
		Username:   strings.TrimSpace(raw.Username),
		Password:   raw.Password,
		PrivateKey: strings.TrimSpace(raw.PrivateKey),
		PublicKey:  strings.TrimSpace(raw.PublicKey),
		Passphrase: raw.Passphrase,
	}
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
	if strings.TrimSpace(raw.Username) != "" || strings.TrimSpace(raw.PrivateKey) != "" {
		return CredModeStatic
	}
	return CredModeSearch
}

// ResolveLogin loads username/password for an RDP/SSH item.
func ResolveLogin(c *Client, settings json.RawMessage, cipherID *string, itemName string) (user, pass string, err error) {
	sec, err := ResolveSecret(c, settings, cipherID, itemName, nil)
	if err != nil {
		return "", "", err
	}
	return sec.Username, sec.Password, nil
}

// ResolveSecret loads username/password and SSH key material.
// Search looks in the vault first, then catalog credential entries by name.
func ResolveSecret(c *Client, settings json.RawMessage, cipherID *string, itemName string, catalog []models.Item) (Secret, error) {
	raw := parseCredSettings(settings)
	mode := InferCredentialMode(settings, cipherID)
	switch mode {
	case CredModeStatic:
		sec := SecretFromSettings(settings)
		if sec.Username == "" && sec.PrivateKey == "" {
			return Secret{}, fmt.Errorf("set a username (static credentials)")
		}
		return sec, nil
	case CredModeLinked:
		if c == nil || !c.Unlocked() {
			return Secret{}, fmt.Errorf("unlock the vault to use the linked login")
		}
		id := ""
		if cipherID != nil {
			id = strings.TrimSpace(*cipherID)
		}
		if id == "" {
			return Secret{}, fmt.Errorf("link a vault login from Private or Shared")
		}
		return c.DecryptSecret(id)
	default:
		q := strings.TrimSpace(raw.VaultSearch)
		if q == "" {
			q = strings.TrimSpace(itemName)
		}
		if q == "" {
			return Secret{}, fmt.Errorf("set a vault search name, link a login, or use static username")
		}
		if c != nil && c.Unlocked() {
			hit := c.FindLoginByName(q)
			if hit != nil {
				sec, err := c.DecryptSecret(hit.ID)
				if err != nil {
					return Secret{}, err
				}
				return fillCompanionUser(sec, c, catalog, q), nil
			}
		}
		if it := FindCatalogCredential(catalog, q); it != nil {
			sec := secretFromCatalogCredential(c, it)
			if !sec.Empty() {
				return fillCompanionUser(sec, c, catalog, q), nil
			}
			return Secret{}, catalogCredentialEmptyError(it, c)
		}
		if c == nil || !c.Unlocked() {
			return Secret{}, fmt.Errorf("unlock the vault to search for %s", q)
		}
		return Secret{}, fmt.Errorf("no vault login matching %q (searched Private and Shared, then catalog credentials)", q)
	}
}

func secretFromCatalogCredential(c *Client, it *models.Item) Secret {
	sec := SecretFromSettings(it.Settings)
	if !sec.Empty() {
		return sec
	}
	if c == nil || !c.Unlocked() || it.CredentialCipherID == nil {
		return sec
	}
	id := strings.TrimSpace(*it.CredentialCipherID)
	if id == "" {
		return sec
	}
	linked, err := c.DecryptSecret(id)
	if err != nil {
		return sec
	}
	return linked
}

func catalogCredentialEmptyError(it *models.Item, c *Client) error {
	missing := "username, password, or private key"
	var cs models.CredentialSettings
	_ = json.Unmarshal(it.Settings, &cs)
	if cs.Kind == models.CredKindSSHKey || strings.TrimSpace(cs.PublicKey) != "" {
		missing = "private key"
	}
	vaultHint := "no matching vault login in Private or Shared"
	if c == nil || !c.Unlocked() {
		vaultHint = "unlock the vault to also search Private and Shared"
	}
	return fmt.Errorf("catalog credential %q has no %s; %s", it.Name, missing, vaultHint)
}

// CatalogCredentialHits lists catalog credential entries matching q for the picker.
// Local catalog only — does not require an unlocked vault or a reachable server.
func CatalogCredentialHits(items []models.Item, q string) []Hit {
	want := NormalizeVaultName(q)
	if want == "" {
		return nil
	}
	var out []Hit
	for i := range items {
		it := items[i]
		if it.Type != models.ItemTypeCredential {
			continue
		}
		n := NormalizeVaultName(it.Name)
		if n != want && !strings.Contains(n, want) && !strings.HasPrefix(n, want) {
			continue
		}
		sec := SecretFromSettings(it.Settings)
		kind := "login"
		var cs models.CredentialSettings
		_ = json.Unmarshal(it.Settings, &cs)
		if cs.Kind == models.CredKindSSHKey || sec.PrivateKey != "" || strings.TrimSpace(cs.PublicKey) != "" {
			kind = "ssh_key"
		}
		out = append(out, Hit{
			ID: it.ID, Name: it.Name, Username: sec.Username, Source: "catalog", Kind: kind,
		})
		if len(out) >= 50 {
			break
		}
	}
	return out
}

// FindCatalogCredential matches a reusable credential entry by RDM-style name.
func FindCatalogCredential(items []models.Item, name string) *models.Item {
	want := NormalizeVaultName(name)
	if want == "" {
		return nil
	}
	var prefix, partial *models.Item
	for i := range items {
		it := &items[i]
		if it.Type != models.ItemTypeCredential {
			continue
		}
		n := NormalizeVaultName(it.Name)
		if n == want {
			cp := *it
			return &cp
		}
		if prefix == nil && strings.HasPrefix(n, want) {
			cp := *it
			prefix = &cp
		}
		if partial == nil && (strings.Contains(n, want) || strings.Contains(want, n)) {
			cp := *it
			partial = &cp
		}
	}
	if prefix != nil {
		return prefix
	}
	return partial
}

func fillCompanionUser(sec Secret, c *Client, catalog []models.Item, q string) Secret {
	if strings.TrimSpace(sec.Username) != "" {
		return sec
	}
	uq := companionUserQuery(q)
	if uq == "" {
		return sec
	}
	if c != nil && c.Unlocked() {
		if hit := c.FindLoginByName(uq); hit != nil {
			if user, err := c.DecryptSecret(hit.ID); err == nil && user.Username != "" {
				sec.Username = user.Username
				if sec.Password == "" {
					sec.Password = user.Password
				}
				return sec
			}
		}
	}
	if it := FindCatalogCredential(catalog, uq); it != nil {
		user := SecretFromSettings(it.Settings)
		if user.Username != "" {
			sec.Username = user.Username
			if sec.Password == "" {
				sec.Password = user.Password
			}
		}
	}
	return sec
}

// companionUserQuery maps #ARCNET_SSH → #ARCNET_USER.
func companionUserQuery(q string) string {
	q = strings.TrimSpace(q)
	for _, suf := range []string{"_SSH", "_ssh"} {
		if strings.HasSuffix(q, suf) {
			return q[:len(q)-len(suf)] + "_USER"
		}
	}
	return ""
}
