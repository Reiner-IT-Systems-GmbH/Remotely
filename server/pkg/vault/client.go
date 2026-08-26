package vault

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
)

const (
	CipherLogin  = 1
	CipherSSHKey = 5
)

type Cipher struct {
	ID             string        `json:"Id"`
	OrganizationID *string       `json:"OrganizationId"`
	Type           int           `json:"Type"`
	Name           EncString     `json:"Name"`
	Login          *LoginCipher  `json:"Login,omitempty"`
	SshKey         *SshKeyCipher `json:"SshKey,omitempty"`
	Revision       string        `json:"RevisionDate"`
}

func (c *Cipher) UnmarshalJSON(b []byte) error {
	type alias Cipher
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*c = Cipher(a)
	var extra struct {
		SshKey *SshKeyCipher `json:"sshKey"`
		Login  *LoginCipher  `json:"login"`
	}
	if json.Unmarshal(b, &extra) == nil {
		if c.SshKey == nil {
			c.SshKey = extra.SshKey
		}
		if c.Login == nil {
			c.Login = extra.Login
		}
	}
	return nil
}

type LoginCipher struct {
	Username EncString `json:"Username"`
	Password EncString `json:"Password"`
	URIs     []struct {
		URI EncString `json:"Uri"`
	} `json:"Uris"`
}

type SshKeyCipher struct {
	PrivateKey     EncString `json:"PrivateKey"`
	PublicKey      EncString `json:"PublicKey"`
	KeyFingerprint EncString `json:"KeyFingerprint"`
}

func (s *SshKeyCipher) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	load := func(dst *EncString, keys ...string) {
		for _, k := range keys {
			if v, ok := raw[k]; ok && string(v) != "null" {
				_ = json.Unmarshal(v, dst)
				return
			}
		}
	}
	load(&s.PrivateKey, "PrivateKey", "privateKey")
	load(&s.PublicKey, "PublicKey", "publicKey")
	load(&s.KeyFingerprint, "KeyFingerprint", "keyFingerprint")
	return nil
}

type Client struct {
	baseURL      string
	httpClient   *http.Client
	email        string
	masterKey    []byte
	userKey      []byte
	ciphers      []Cipher
	ciphersRaw   json.RawMessage
	protectedKey string
	kdf          preloginResponse
	mu           sync.RWMutex
	unlocked     bool
}

func NewClient(baseURL string) *Client {
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

type preloginResponse struct {
	Kdf            int    `json:"kdf"`
	KdfIterations  int    `json:"kdfIterations"`
	KdfMemory      int    `json:"kdfMemory"`
	KdfParallelism int    `json:"kdfParallelism"`
	Salt           string `json:"kdfSalt"`
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	Key         string `json:"Key"`
}

type syncResponse struct {
	Ciphers []Cipher `json:"Ciphers"`
}

func (c *Client) Unlock(ctx context.Context, email, masterPassword string) error {
	c.email = email
	pre, err := c.prelogin(ctx, email)
	if err != nil {
		return err
	}
	mk, err := DeriveMasterKey(masterPassword, pre)
	if err != nil {
		return err
	}
	c.masterKey = mk
	c.kdf = *pre
	tok, userKey, protectedKey, err := c.authenticate(ctx, email, masterPassword, pre)
	if err != nil {
		return err
	}
	_ = tok
	c.userKey = userKey
	c.protectedKey = protectedKey
	if err := c.sync(ctx, tok); err != nil {
		return err
	}
	c.unlocked = true
	return nil
}

func (c *Client) prelogin(ctx context.Context, email string) (*preloginResponse, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/identity/accounts/prelogin?email="+url.QueryEscape(email), nil)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("prelogin: %s", resp.Status)
	}
	var pre preloginResponse
	if err := json.NewDecoder(resp.Body).Decode(&pre); err != nil {
		return nil, err
	}
	return &pre, nil
}

func (c *Client) authenticate(ctx context.Context, email, password string, pre *preloginResponse) (token string, userKey []byte, protectedKey string, err error) {
	hash := HashPassword(password, pre)
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("username", email)
	form.Set("password", hash)
	form.Set("scope", "api offline_access")
	form.Set("client_id", "web")
	form.Set("deviceType", "9")
	form.Set("deviceIdentifier", "remotely-desktop")
	form.Set("deviceName", "Remotely")
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", nil, "", fmt.Errorf("auth failed: %s %s", resp.Status, string(body))
	}
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", nil, "", err
	}
	userKey, err = DecryptUserKey(tr.Key, c.masterKey)
	return tr.AccessToken, userKey, tr.Key, err
}

func (c *Client) sync(ctx context.Context, token string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/sync", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("sync: %s", resp.Status)
	}
	var sr struct {
		Ciphers json.RawMessage `json:"Ciphers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return err
	}
	var ciphers []Cipher
	if len(sr.Ciphers) > 0 {
		if err := json.Unmarshal(sr.Ciphers, &ciphers); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.ciphers = ciphers
	c.ciphersRaw = sr.Ciphers
	c.mu.Unlock()
	return nil
}

func (c *Client) ExportSnapshot() (*models.VaultSnapshot, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.unlocked {
		return nil, errors.New("vault is locked")
	}
	raw, err := json.Marshal(c.ciphers)
	if err != nil {
		return nil, err
	}
	return &models.VaultSnapshot{
		Email:          c.email,
		ProtectedKey:   c.protectedKey,
		Ciphers:        raw,
		Kdf:            c.kdf.Kdf,
		KdfIterations:  c.kdf.KdfIterations,
		KdfMemory:      c.kdf.KdfMemory,
		KdfParallelism: c.kdf.KdfParallelism,
		Salt:           c.kdf.Salt,
		UpdatedAt:      time.Now().UTC(),
	}, nil
}

func (c *Client) UnlockFromSnapshot(snap *models.VaultSnapshot, masterPassword string) error {
	if snap == nil || snap.ProtectedKey == "" {
		return errors.New("encrypted vault snapshot is empty")
	}
	salt := snap.Salt
	if salt == "" && snap.Email != "" {
		salt = base64.StdEncoding.EncodeToString([]byte(strings.ToLower(snap.Email)))
	}
	pre := &preloginResponse{
		Kdf: snap.Kdf, KdfIterations: snap.KdfIterations,
		KdfMemory: snap.KdfMemory, KdfParallelism: snap.KdfParallelism, Salt: salt,
	}
	mk, err := DeriveMasterKey(masterPassword, pre)
	if err != nil {
		return err
	}
	userKey, err := DecryptUserKey(snap.ProtectedKey, mk)
	if err != nil {
		return fmt.Errorf("wrong master password or corrupt snapshot: %w", err)
	}
	var ciphers []Cipher
	if len(snap.Ciphers) > 0 {
		if err := json.Unmarshal(snap.Ciphers, &ciphers); err != nil {
			return err
		}
	}
	c.mu.Lock()
	c.email = snap.Email
	c.masterKey = mk
	c.userKey = userKey
	c.protectedKey = snap.ProtectedKey
	c.kdf = *pre
	c.ciphers = ciphers
	c.ciphersRaw = snap.Ciphers
	c.unlocked = true
	c.mu.Unlock()
	return nil
}

func (c *Client) Search(query string) []Cipher {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.unlocked {
		return nil
	}
	q := strings.ToLower(query)
	var out []Cipher
	for _, cp := range c.ciphers {
		name, _ := cp.Name.Decrypt(c.userKey)
		if strings.Contains(strings.ToLower(name), q) {
			out = append(out, cp)
		}
	}
	return out
}

func (c *Client) GetCipher(id string) (*Cipher, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for i := range c.ciphers {
		if c.ciphers[i].ID == id {
			cp := c.ciphers[i]
			return &cp, nil
		}
	}
	return nil, errors.New("cipher not found")
}

func (c *Client) DecryptLogin(cipherID string) (username, password string, err error) {
	sec, err := c.DecryptSecret(cipherID)
	if err != nil {
		return "", "", err
	}
	if sec.Username == "" && sec.PrivateKey != "" {
		return "", "", errors.New("ssh key cipher has no username")
	}
	return sec.Username, sec.Password, nil
}

func (c *Client) DecryptSecret(cipherID string) (Secret, error) {
	cp, err := c.GetCipher(cipherID)
	if err != nil {
		return Secret{}, err
	}
	if cp.Type == CipherSSHKey || cp.SshKey != nil {
		if cp.SshKey == nil {
			return Secret{}, errors.New("not an ssh key cipher")
		}
		priv, err := cp.SshKey.PrivateKey.Decrypt(c.userKey)
		if err != nil {
			return Secret{}, err
		}
		pub, _ := cp.SshKey.PublicKey.Decrypt(c.userKey)
		return Secret{PrivateKey: priv, PublicKey: pub}, nil
	}
	if cp.Login == nil {
		return Secret{}, errors.New("not a login cipher")
	}
	u, err := cp.Login.Username.Decrypt(c.userKey)
	if err != nil {
		return Secret{}, err
	}
	p, err := cp.Login.Password.Decrypt(c.userKey)
	return Secret{Username: u, Password: p}, err
}

func (c *Client) Unlocked() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.unlocked
}

func (c *Client) Lock() {
	c.mu.Lock()
	c.unlocked = false
	c.masterKey = nil
	c.userKey = nil
	c.protectedKey = ""
	c.ciphers = nil
	c.ciphersRaw = nil
	c.mu.Unlock()
}

func (c *Client) Email() string { return c.email }

func (c *Client) SetBaseURL(raw string) {
	c.baseURL = strings.TrimRight(strings.TrimSpace(raw), "/")
}

func (c *Client) BaseURL() string { return c.baseURL }

type Hit struct {
	ID       string
	Name     string
	Username string
	Source   string // "private" or "shared"
	Kind     string // login | ssh_key
}

func (c *Client) isPersonal(cp Cipher) bool {
	return cp.OrganizationID == nil || *cp.OrganizationID == ""
}

func (c *Client) SearchShared(query string) []Hit {
	return c.searchHits(query, false)
}

func (c *Client) SearchPersonal(query string) []Hit {
	return c.searchHits(query, true)
}

// SearchAll returns personal (Private) hits first, then organization (Shared) hits.
func (c *Client) SearchAll(query string) []Hit {
	personal := c.searchHits(query, true)
	shared := c.searchHits(query, false)
	out := make([]Hit, 0, len(personal)+len(shared))
	out = append(out, personal...)
	out = append(out, shared...)
	if len(out) > 200 {
		return out[:200]
	}
	return out
}

func (c *Client) HitByID(id string) *Hit {
	if c == nil || id == "" || !c.Unlocked() {
		return nil
	}
	cp, err := c.GetCipher(id)
	if err != nil || (cp.Type != CipherLogin && cp.Type != CipherSSHKey) {
		return nil
	}
	name, err := cp.Name.Decrypt(c.userKey)
	if err != nil {
		return nil
	}
	hit := Hit{ID: cp.ID, Name: name, Source: "shared", Kind: "login"}
	if c.isPersonal(*cp) {
		hit.Source = "private"
	}
	if cp.Type == CipherSSHKey {
		hit.Kind = "ssh_key"
	} else if cp.Login != nil {
		hit.Username, _ = cp.Login.Username.Decrypt(c.userKey)
	}
	return &hit
}

func (c *Client) searchHits(query string, personal bool) []Hit {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.unlocked {
		return nil
	}
	q := NormalizeVaultName(query)
	src := "shared"
	if personal {
		src = "private"
	}
	var out []Hit
	for _, cp := range c.ciphers {
		if c.isPersonal(cp) != personal || (cp.Type != CipherLogin && cp.Type != CipherSSHKey) {
			continue
		}
		name, err := cp.Name.Decrypt(c.userKey)
		if err != nil {
			continue
		}
		if q != "" && !strings.Contains(NormalizeVaultName(name), q) {
			continue
		}
		hit := Hit{ID: cp.ID, Name: name, Source: src, Kind: "login"}
		if cp.Type == CipherSSHKey {
			hit.Kind = "ssh_key"
		} else if cp.Login != nil {
			hit.Username, _ = cp.Login.Username.Decrypt(c.userKey)
		}
		out = append(out, hit)
		if len(out) >= 200 {
			break
		}
	}
	return out
}

func (c *Client) FindPersonalByName(name string) *Hit {
	name = strings.TrimSpace(name)
	if name == "" || !c.Unlocked() {
		return nil
	}
	hits := c.SearchPersonal(name)
	lower := strings.ToLower(name)
	var partial *Hit
	for i := range hits {
		h := hits[i]
		if strings.EqualFold(h.Name, name) {
			return &h
		}
		if partial == nil && strings.Contains(strings.ToLower(h.Name), lower) {
			cp := h
			partial = &cp
		}
	}
	return partial
}

func DecryptUserKey(encKey string, masterKey []byte) ([]byte, error) {
	es, err := ParseEncString(encKey)
	if err != nil {
		es = EncString{Type: 2, Data: encKey}
	}
	plain, err := es.Decrypt(masterKey)
	if err != nil {
		return nil, err
	}
	return []byte(plain), nil
}

func DeriveMasterKey(password string, pre *preloginResponse) ([]byte, error) {
	salt, err := base64.StdEncoding.DecodeString(pre.Salt)
	if err != nil {
		return nil, err
	}
	if pre.Kdf == 0 {
		return PBKDF2SHA256(password, salt, pre.KdfIterations, 64)
	}
	return Argon2idKey(password, salt, pre.KdfIterations, pre.KdfMemory, pre.KdfParallelism, 64)
}

func HashPassword(password string, pre *preloginResponse) string {
	mk, _ := DeriveMasterKey(password, pre)
	h := sha256.Sum256(mk)
	return base64.StdEncoding.EncodeToString(h[:])
}
