package vault

import (
	"bytes"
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
	"golang.org/x/crypto/pbkdf2"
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
	orgKeys      map[string][]byte
	orgKeysEnc   map[string]string
	ciphers      []Cipher
	ciphersRaw   json.RawMessage
	protectedKey string
	kdf          preloginResponse
	mu           sync.RWMutex
	unlocked     bool
}

func NewClient(baseURL string) *Client {
	return &Client{
		baseURL:    normalizeVaultURL(baseURL),
		httpClient: &http.Client{Timeout: 45 * time.Second},
	}
}

func normalizeVaultURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil {
		u.Fragment = ""
		raw = strings.TrimRight(u.String(), "/")
	} else {
		raw = strings.TrimRight(raw, "/")
	}
	for _, suffix := range []string{"/identity", "/api"} {
		raw = strings.TrimSuffix(raw, suffix)
	}
	return strings.TrimRight(raw, "/")
}

type preloginResponse struct {
	Kdf            int    `json:"kdf"`
	KdfIterations  int    `json:"kdfIterations"`
	KdfMemory      int    `json:"kdfMemory"`
	KdfParallelism int    `json:"kdfParallelism"`
	Salt           string `json:"kdfSalt"`
}

type tokenResponse struct {
	AccessToken               string `json:"access_token"`
	Key                       string `json:"Key"`
	MasterKeyEncryptedUserKey string `json:"MasterKeyEncryptedUserKey"`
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
	c.userKey = userKey
	c.protectedKey = protectedKey
	if err := c.sync(ctx, tok); err != nil {
		return err
	}
	c.unlocked = true
	return nil
}

func (c *Client) prelogin(ctx context.Context, email string) (*preloginResponse, error) {
	body, _ := json.Marshal(map[string]string{"email": email})
	paths := []string{
		"/identity/accounts/prelogin",
		"/identity/accounts/prelogin/password",
		"/api/accounts/prelogin",
	}
	var lastErr error
	for _, path := range paths {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, strings.NewReader(string(body)))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		c.setClientHeaders(req)
		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		payload, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			lastErr = fmt.Errorf("prelogin: %s", resp.Status)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("prelogin: %s", resp.Status)
		}
		var pre preloginResponse
		if err := json.Unmarshal(payload, &pre); err != nil {
			return nil, err
		}
		pre.applyEmailSalt(email)
		return &pre, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("prelogin: 404 Not Found")
}

func (p *preloginResponse) applyEmailSalt(email string) {
	if strings.TrimSpace(p.Salt) == "" {
		p.Salt = base64.StdEncoding.EncodeToString([]byte(normalizeEmail(email)))
	}
}

func (c *Client) setClientHeaders(req *http.Request) {
	req.Header.Set("Device-Type", "21")
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", "2024.6.0")
}

func (c *Client) authenticate(ctx context.Context, email, password string, pre *preloginResponse) (token string, userKey []byte, protectedKey string, err error) {
	hash, err := HashPassword(password, pre)
	if err != nil {
		return "", nil, "", err
	}
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("username", email)
	form.Set("password", hash)
	form.Set("scope", "api offline_access")
	form.Set("client_id", "web")
	form.Set("deviceType", "21")
	form.Set("deviceIdentifier", "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	form.Set("deviceName", "Remotely")
	paths := []string{"/identity/connect/token", "/connect/token"}
	var lastErr error
	for _, path := range paths {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, strings.NewReader(form.Encode()))
		if reqErr != nil {
			return "", nil, "", reqErr
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		c.setClientHeaders(req)
		resp, doErr := c.httpClient.Do(req)
		if doErr != nil {
			lastErr = doErr
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			lastErr = fmt.Errorf("auth failed: %s", resp.Status)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			if strings.Contains(msg, "TwoFactor") || strings.Contains(msg, "twoFactor") {
				return "", nil, "", fmt.Errorf("Vaultwarden requires two-factor authentication for password login")
			}
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return "", nil, "", fmt.Errorf("auth failed: %s %s", resp.Status, msg)
		}
		var tr tokenResponse
		if err := json.Unmarshal(body, &tr); err != nil {
			return "", nil, "", err
		}
		protected := tr.Key
		if protected == "" {
			protected = tr.MasterKeyEncryptedUserKey
		}
		if protected == "" {
			return "", nil, "", errors.New("auth succeeded but vault key missing")
		}
		userKey, err = DecryptUserKey(protected, c.masterKey)
		return tr.AccessToken, userKey, protected, err
	}
	if lastErr != nil {
		return "", nil, "", lastErr
	}
	return "", nil, "", fmt.Errorf("auth failed: 404 Not Found")
}

type orgKeyEntry struct {
	ID  string `json:"Id"`
	Key string `json:"Key"`
}

func (c *Client) sync(ctx context.Context, token string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/sync", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	c.setClientHeaders(req)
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
		Profile struct {
			Organizations []orgKeyEntry `json:"Organizations"`
		} `json:"Profile"`
		Organizations []orgKeyEntry `json:"Organizations"`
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
	orgEnc := map[string]string{}
	for _, e := range sr.Profile.Organizations {
		if e.ID != "" && e.Key != "" {
			orgEnc[e.ID] = e.Key
		}
	}
	for _, e := range sr.Organizations {
		if e.ID != "" && e.Key != "" {
			orgEnc[e.ID] = e.Key
		}
	}
	orgKeys := decryptOrgKeys(orgEnc, c.userKey)
	c.mu.Lock()
	c.ciphers = ciphers
	c.ciphersRaw = sr.Ciphers
	c.orgKeysEnc = orgEnc
	c.orgKeys = orgKeys
	c.mu.Unlock()
	return nil
}

func decryptOrgKeys(enc map[string]string, userKey []byte) map[string][]byte {
	out := make(map[string][]byte, len(enc))
	for id, wrapped := range enc {
		es, err := ParseEncString(wrapped)
		if err != nil {
			continue
		}
		plain, err := es.Decrypt(userKey)
		if err != nil {
			continue
		}
		key := []byte(plain)
		if len(key) == 32 {
			key = StretchMasterKey(key)
		}
		if len(key) >= 64 {
			out[id] = key
		}
	}
	return out
}

func (c *Client) ExportSnapshot() (*models.VaultSnapshot, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.unlocked {
		return nil, errors.New("vault is locked")
	}
	raw, err := marshalSnapshotCiphers(c.ciphers, c.orgKeysEnc)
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

type snapshotCiphers struct {
	Ciphers []Cipher          `json:"Ciphers"`
	OrgKeys map[string]string `json:"OrgKeys,omitempty"`
}

func marshalSnapshotCiphers(ciphers []Cipher, orgKeys map[string]string) (json.RawMessage, error) {
	if len(orgKeys) == 0 {
		return json.Marshal(ciphers)
	}
	return json.Marshal(snapshotCiphers{Ciphers: ciphers, OrgKeys: orgKeys})
}

func parseSnapshotCiphers(raw json.RawMessage) (ciphers []Cipher, orgKeys map[string]string, err error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, nil, nil
	}
	if raw[0] == '[' {
		err = json.Unmarshal(raw, &ciphers)
		return ciphers, nil, err
	}
	var env snapshotCiphers
	if err = json.Unmarshal(raw, &env); err != nil {
		return nil, nil, err
	}
	return env.Ciphers, env.OrgKeys, nil
}

func (c *Client) UnlockFromSnapshot(snap *models.VaultSnapshot, masterPassword string) error {
	if snap == nil || snap.ProtectedKey == "" {
		return errors.New("encrypted vault snapshot is empty")
	}
	salt := snap.Salt
	if salt == "" && snap.Email != "" {
		salt = base64.StdEncoding.EncodeToString([]byte(normalizeEmail(snap.Email)))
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
		legacy, lerr := deriveLegacyMasterKey64(masterPassword, pre)
		if lerr != nil {
			return fmt.Errorf("wrong master password or corrupt snapshot: %w", err)
		}
		userKey, err = DecryptUserKey(snap.ProtectedKey, legacy)
		if err != nil {
			return fmt.Errorf("wrong master password or corrupt snapshot: %w", err)
		}
		mk = legacy
	}
	ciphers, orgEnc, err := parseSnapshotCiphers(snap.Ciphers)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.email = snap.Email
	c.masterKey = mk
	c.userKey = userKey
	c.protectedKey = snap.ProtectedKey
	c.kdf = *pre
	c.ciphers = ciphers
	c.ciphersRaw = snap.Ciphers
	c.orgKeysEnc = orgEnc
	c.orgKeys = decryptOrgKeys(orgEnc, userKey)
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
	key := c.keyForCipher(*cp)
	if cp.Type == CipherSSHKey || cp.SshKey != nil {
		if cp.SshKey == nil {
			return Secret{}, errors.New("not an ssh key cipher")
		}
		priv, err := cp.SshKey.PrivateKey.Decrypt(key)
		if err != nil {
			return Secret{}, err
		}
		pub, _ := cp.SshKey.PublicKey.Decrypt(key)
		return Secret{PrivateKey: priv, PublicKey: pub}, nil
	}
	if cp.Login == nil {
		return Secret{}, errors.New("not a login cipher")
	}
	u, err := cp.Login.Username.Decrypt(key)
	if err != nil {
		return Secret{}, err
	}
	p, err := cp.Login.Password.Decrypt(key)
	return Secret{Username: u, Password: p}, err
}

func (c *Client) keyForCipher(cp Cipher) []byte {
	if cp.OrganizationID != nil && *cp.OrganizationID != "" && c.orgKeys != nil {
		if k, ok := c.orgKeys[*cp.OrganizationID]; ok && len(k) >= 64 {
			return k
		}
	}
	return c.userKey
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
	c.orgKeys = nil
	c.orgKeysEnc = nil
	c.protectedKey = ""
	c.ciphers = nil
	c.ciphersRaw = nil
	c.mu.Unlock()
}

func (c *Client) Email() string { return c.email }

func (c *Client) SetBaseURL(raw string) {
	c.baseURL = normalizeVaultURL(raw)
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
	name, err := cp.Name.Decrypt(c.keyForCipher(*cp))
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
		hit.Username, _ = cp.Login.Username.Decrypt(c.keyForCipher(*cp))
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
		key := c.keyForCipher(cp)
		name, err := cp.Name.Decrypt(key)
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
			hit.Username, _ = cp.Login.Username.Decrypt(key)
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
	var plain string
	if es.Type == 0 {
		key := masterKey
		if len(key) > 32 {
			key = key[:32]
		}
		plain, err = DecryptType0(es.Data, key)
	} else {
		key := masterKey
		if len(key) == 32 {
			key = StretchMasterKey(masterKey)
		}
		plain, err = es.Decrypt(key)
	}
	if err != nil {
		return nil, err
	}
	out := []byte(plain)
	if len(out) == 32 {
		out = StretchMasterKey(out)
	}
	return out, nil
}

func kdfSalt(pre *preloginResponse) ([]byte, error) {
	if pre == nil {
		return nil, errors.New("missing kdf parameters")
	}
	salt := strings.TrimSpace(pre.Salt)
	if salt == "" {
		return nil, errors.New("missing kdf salt")
	}
	decoded, err := base64.StdEncoding.DecodeString(salt)
	if err != nil || len(decoded) == 0 {
		return []byte(salt), nil
	}
	return decoded, nil
}

func DeriveMasterKey(password string, pre *preloginResponse) ([]byte, error) {
	salt, err := kdfSalt(pre)
	if err != nil {
		return nil, err
	}
	if pre.Kdf == 0 {
		return PBKDF2SHA256(password, salt, pre.KdfIterations, 32)
	}
	sum := sha256.Sum256(salt)
	mem := pre.KdfMemory
	if mem > 0 && mem < 1024 {
		mem *= 1024
	}
	return Argon2idKey(password, sum[:], pre.KdfIterations, mem, pre.KdfParallelism, 32)
}

func deriveLegacyMasterKey64(password string, pre *preloginResponse) ([]byte, error) {
	salt, err := kdfSalt(pre)
	if err != nil {
		return nil, err
	}
	if pre.Kdf == 0 {
		return PBKDF2SHA256(password, salt, pre.KdfIterations, 64)
	}
	return Argon2idKey(password, salt, pre.KdfIterations, pre.KdfMemory, pre.KdfParallelism, 64)
}

func HashPassword(password string, pre *preloginResponse) (string, error) {
	mk, err := DeriveMasterKey(password, pre)
	if err != nil {
		return "", err
	}
	h := pbkdf2.Key(mk, []byte(password), 1, 32, sha256.New)
	return base64.StdEncoding.EncodeToString(h), nil
}
