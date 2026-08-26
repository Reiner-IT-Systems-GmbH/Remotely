package models

import (
	"encoding/json"
	"time"
)

type Role string

const (
	RoleAdmin      Role = "admin"
	RoleManager    Role = "manager"
	RoleTechnician Role = "technician"
)

type ItemType string

const (
	ItemTypeRDP        ItemType = "rdp"
	ItemTypeSSH        ItemType = "ssh"
	ItemTypeVPN        ItemType = "vpn"
	ItemTypeWeb        ItemType = "web"
	ItemTypeCredential ItemType = "credential"
	ItemTypeSync       ItemType = "sync"
)

// VPNMode controls how a folder or connection picks a tunnel — Devolutions-style.
// inherit walks parent folders; none disables VPN; specific uses VPNItemID.
type VPNMode string

const (
	VPNModeInherit  VPNMode = "inherit"
	VPNModeNone     VPNMode = "none"
	VPNModeSpecific VPNMode = "specific"
)

type IconKind string

const (
	IconKindLucide IconKind = "lucide"
	IconKindCustom IconKind = "custom"
)

type Organization struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Slug       string    `json:"slug"`
	RowVersion int64     `json:"row_version"`
	UpdatedAt  time.Time `json:"updated_at"`
	CreatedAt  time.Time `json:"created_at"`
}

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	DisplayName  string    `json:"display_name"`
	PasswordHash string    `json:"-"`
	IsAdmin      bool      `json:"is_admin"`
	TOTPSecret   string    `json:"-"`
	TOTPEnabled  bool      `json:"totp_enabled"`
	RowVersion   int64     `json:"row_version"`
	UpdatedAt    time.Time `json:"updated_at"`
	CreatedAt    time.Time `json:"created_at"`
}

type Group struct {
	ID         string    `json:"id"`
	OrgID      string    `json:"org_id"`
	Name       string    `json:"name"`
	RowVersion int64     `json:"row_version"`
	UpdatedAt  time.Time `json:"updated_at"`
	CreatedAt  time.Time `json:"created_at"`
}

type GroupMember struct {
	GroupID string `json:"group_id"`
	UserID  string `json:"user_id"`
}

type Folder struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"org_id"`
	OwnerUserID *string   `json:"owner_user_id,omitempty"` // set = personal private catalog
	ParentID    *string   `json:"parent_id,omitempty"`
	Name        string    `json:"name"`
	IconKind    IconKind  `json:"icon_kind"`
	IconRef     string    `json:"icon_ref"`
	VPNMode     VPNMode   `json:"vpn_mode"`
	VPNItemID   *string   `json:"vpn_item_id,omitempty"`
	RowVersion  int64     `json:"row_version"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedAt   time.Time `json:"created_at"`
}

type FolderACL struct {
	FolderID string `json:"folder_id"`
	GroupID  string `json:"group_id"`
	Role     Role   `json:"role"`
}

type RDPSettings struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	VaultSearch    string `json:"vault_search,omitempty"`
	CredentialMode string `json:"credential_mode,omitempty"` // linked | static | search
}

type SSHSettings struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	PrivateKey     string `json:"private_key,omitempty"`
	Passphrase     string `json:"passphrase,omitempty"`
	VaultSearch    string `json:"vault_search,omitempty"`
	CredentialMode string `json:"credential_mode,omitempty"` // linked | static | search
}

const (
	CredKindPassword = "password"
	CredKindSSHKey   = "ssh_key"
)

// CredentialSettings is a reusable catalog entry (RDM-style #ARCNET_SSH / #ARCNET_USER).
type CredentialSettings struct {
	Kind        string `json:"kind,omitempty"` // password | ssh_key
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	Passphrase  string `json:"passphrase,omitempty"`
	VaultSearch string `json:"vault_search,omitempty"`
}

type VPNSettings struct {
	Provider      string   `json:"provider"` // wireguard | openvpn | sonicwall
	ConfigName    string   `json:"config_name"`
	ConfigText    string   `json:"config_text,omitempty"` // full WireGuard / OpenVPN paste
	Endpoint      string   `json:"endpoint,omitempty"`
	Addresses     []string `json:"addresses,omitempty"`
	DNS           []string `json:"dns,omitempty"`
	AllowedIPs    []string `json:"allowed_ips,omitempty"`
	Username      string   `json:"username,omitempty"`
	PrivateKey    string   `json:"private_key,omitempty"`
	PeerPublicKey string   `json:"peer_public_key,omitempty"`
	PresharedKey  string   `json:"preshared_key,omitempty"`
	Keepalive     int      `json:"keepalive,omitempty"`
}

type WebSettings struct {
	URL string `json:"url"`
}

type Item struct {
	ID                 string          `json:"id"`
	OrgID              string          `json:"org_id"`
	OwnerUserID        *string         `json:"owner_user_id,omitempty"` // set = personal private catalog
	FolderID           string          `json:"folder_id"`
	Name               string          `json:"name"`
	Type               ItemType        `json:"type"`
	Settings           json.RawMessage `json:"settings"`
	CredentialCipherID *string         `json:"credential_cipher_id,omitempty"`
	VPNMode            VPNMode         `json:"vpn_mode"`
	VPNItemID          *string         `json:"vpn_item_id,omitempty"`
	ConfigCipherID     *string         `json:"config_cipher_id,omitempty"`
	RowVersion         int64           `json:"row_version"`
	UpdatedAt          time.Time       `json:"updated_at"`
	CreatedAt          time.Time       `json:"created_at"`
}

type AuditEvent struct {
	ID        string    `json:"id"`
	ActorID   string    `json:"actor_id"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Details   string    `json:"details"`
	DeviceID  string    `json:"device_id"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
	Timestamp time.Time `json:"timestamp"`
}

type ItemOutboxEntry struct {
	ID        string          `json:"id"`
	ItemID    string          `json:"item_id"`
	Operation string          `json:"operation"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

// VaultSnapshot is a per-user Bitwarden blob. Ciphers and ProtectedKey stay EncString-encrypted.
type VaultSnapshot struct {
	UserID         string          `json:"user_id,omitempty"`
	Email          string          `json:"email"`
	ProtectedKey   string          `json:"protected_key"`
	Ciphers        json.RawMessage `json:"ciphers"`
	Kdf            int             `json:"kdf"`
	KdfIterations  int             `json:"kdf_iterations"`
	KdfMemory      int             `json:"kdf_memory"`
	KdfParallelism int             `json:"kdf_parallelism"`
	Salt           string          `json:"salt"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

type SyncDelta struct {
	Organizations []Organization `json:"organizations"`
	Folders       []Folder       `json:"folders"`
	Items         []Item         `json:"items"`
	Groups        []Group        `json:"groups"`
	Since         time.Time      `json:"since"`
	ServerTime    time.Time      `json:"server_time"`
}

type Capabilities struct {
	Desktop         bool       `json:"desktop"`
	Offline         bool       `json:"offline"`     // desktop can queue mutations / work from local cache
	ServerDown      bool       `json:"server_down"` // active datasource /sync or /healthz unreachable
	VaultUnlock     bool       `json:"vault_unlock"`
	VaultUnlocked   bool       `json:"vault_unlocked"`
	SessionUnlocked bool       `json:"session_unlocked"` // datasource password held after Connect
	Connect         bool       `json:"connect"`
	ActiveVPN       string     `json:"active_vpn,omitempty"`
	LastSyncedAt    *time.Time `json:"last_synced_at,omitempty"`
}

// Datasource is a desktop connection to a Remotely server.
type Datasource struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	ServerURL  string     `json:"server_url"`
	Email      string     `json:"email"`
	VaultURL   string     `json:"vault_url,omitempty"`
	Active     bool       `json:"active"`
	LastSync   *time.Time `json:"last_sync,omitempty"`
	HasCatalog bool       `json:"has_catalog"`
	Unlocked   bool       `json:"unlocked"` // session password currently held for this datasource
}
