package rdmimport

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
)

// Devolutions ConnectionType integers.
const (
	rdmRDP        = 1
	rdmWeb        = 5
	rdmGroup      = 25
	rdmCredential = 26
	rdmSync       = 59
	rdmSSH        = 77
	rdmCredSSHKey = 14 // Credentials.CredentialType for SSH private keys
)

// VPN.Mode 5 is Inherited in RDM JSON exports from this tenant.
const rdmVPNInherited = 5

type Export struct {
	Connections []Connection `json:"Connections"`
	DatabaseID  string       `json:"DatabaseID"`
	Version     int          `json:"Version"`
}

type Connection struct {
	ID                                 string          `json:"ID"`
	Name                               string          `json:"Name"`
	Group                              string          `json:"Group"`
	ConnectionType                     int             `json:"ConnectionType"`
	Url                                string          `json:"Url"`
	WebBrowserUrl                      string          `json:"WebBrowserUrl"`
	Terminal                           *Terminal       `json:"Terminal"`
	VPN                                *VPN            `json:"VPN"`
	GroupDetails                       *GroupDetails   `json:"GroupDetails"`
	CredentialPrivateVaultSearchString string          `json:"CredentialPrivateVaultSearchString"`
	CredentialConnectionSavedPath      string          `json:"CredentialConnectionSavedPath"`
	Credentials                        *CredentialBlob `json:"Credentials"`
	Sync                               json.RawMessage `json:"Sync"`
}

// CredentialBlob is the RDM Credentials object on ConnectionType 26.
type CredentialBlob struct {
	CredentialType int    `json:"CredentialType"`
	UserName       string `json:"UserName"`
	Username       string `json:"Username"`
	Domain         string `json:"Domain"`
	Password       string `json:"Password"`
	PublicKey      string `json:"PublicKey"`
	PrivateKey     string `json:"PrivateKey"`
	Passphrase     string `json:"Passphrase"`
	PrivateKeyType int    `json:"PrivateKeyType"`
}

func (c *CredentialBlob) username() string {
	if c == nil {
		return ""
	}
	if s := strings.TrimSpace(c.UserName); s != "" {
		return s
	}
	u := strings.TrimSpace(c.Username)
	if d := strings.TrimSpace(c.Domain); d != "" && u != "" && !strings.Contains(u, `\`) {
		return d + `\` + u
	}
	return u
}

type Terminal struct {
	Host     string `json:"Host"`
	HostPort int    `json:"HostPort"`
	Username string `json:"Username"`
}

type VPN struct {
	Mode               int    `json:"Mode"`
	Application        int    `json:"Application"`
	ApplicationSubType string `json:"ApplicationSubType"`
	AddOn              *AddOn `json:"AddOn"`
}

type AddOn struct {
	CompressedProperties string `json:"CompressedProperties"`
}

type GroupDetails struct {
	GroupType int `json:"GroupType"`
}

type Plan struct {
	Folders []models.Folder
	Items   []models.Item
	Stats   Stats
}

type Stats struct {
	Folders     int      `json:"folders"`
	RDP         int      `json:"rdp"`
	SSH         int      `json:"ssh"`
	Web         int      `json:"web"`
	VPN         int      `json:"vpn"`
	Credentials int      `json:"credentials"`
	Sync        int      `json:"sync"`
	Skipped     int      `json:"skipped"`
	Warnings    []string `json:"warnings,omitempty"`
}

func Parse(raw []byte) (*Export, error) {
	var exp Export
	if err := json.Unmarshal(raw, &exp); err != nil {
		return nil, fmt.Errorf("rdm json: %w", err)
	}
	if len(exp.Connections) == 0 {
		return nil, fmt.Errorf("rdm json: no Connections")
	}
	return &exp, nil
}

func BuildPlan(orgID string, exp *Export) Plan {
	b := planBuilder{orgID: orgID, now: time.Now().UTC(), pathToID: map[string]string{}}

	var groups []Connection
	var others []Connection
	for _, c := range exp.Connections {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Name) == "" {
			b.plan.Stats.Skipped++
			continue
		}
		if c.ConnectionType == rdmGroup {
			groups = append(groups, c)
		} else {
			others = append(others, c)
		}
	}
	sort.SliceStable(groups, func(i, j int) bool {
		return strings.Count(folderFullPath(groups[i], nil), `\`) < strings.Count(folderFullPath(groups[j], nil), `\`)
	})

	for _, c := range groups {
		path := folderFullPath(c, b.pathToID)
		f := models.Folder{
			ID:         c.ID,
			OrgID:      orgID,
			ParentID:   b.parentID(parentOf(path)),
			Name:       c.Name,
			IconKind:   models.IconKindLucide,
			IconRef:    folderIcon(c.GroupDetails),
			VPNMode:    models.VPNModeInherit,
			RowVersion: 1,
			UpdatedAt:  b.now,
			CreatedAt:  b.now,
		}
		if vpnItem, ok := folderVPNItem(orgID, f.ID, c, b.now); ok {
			f.VPNMode = models.VPNModeSpecific
			f.VPNItemID = &vpnItem.ID
			b.plan.Items = append(b.plan.Items, vpnItem)
			b.plan.Stats.VPN++
		}
		b.addFolder(f, path)
	}

	for _, c := range others {
		folderID := b.ensurePath(normalizePath(c.Group))
		item, ok := connectionItem(orgID, folderID, c, b.now)
		if !ok {
			b.plan.Stats.Skipped++
			b.plan.Stats.Warnings = append(b.plan.Stats.Warnings, "skip "+c.Name+": unsupported ConnectionType "+itoa(c.ConnectionType))
			continue
		}
		b.plan.Items = append(b.plan.Items, item)
		switch item.Type {
		case models.ItemTypeRDP:
			b.plan.Stats.RDP++
		case models.ItemTypeSSH:
			b.plan.Stats.SSH++
		case models.ItemTypeWeb:
			b.plan.Stats.Web++
		case models.ItemTypeCredential:
			b.plan.Stats.Credentials++
		case models.ItemTypeSync:
			b.plan.Stats.Sync++
		case models.ItemTypeVPN:
			b.plan.Stats.VPN++
		}
	}
	return b.plan
}

type planBuilder struct {
	orgID    string
	now      time.Time
	plan     Plan
	pathToID map[string]string
	rootID   string
}

func (b *planBuilder) addFolder(f models.Folder, path string) {
	b.plan.Folders = append(b.plan.Folders, f)
	if path != "" {
		b.pathToID[path] = f.ID
	}
	b.plan.Stats.Folders++
}

func (b *planBuilder) parentID(parentPath string) *string {
	if parentPath == "" {
		return nil
	}
	return connect.OptionalID(b.ensurePath(parentPath))
}

func (b *planBuilder) ensurePath(path string) string {
	path = normalizePath(path)
	if id, ok := b.pathToID[path]; ok {
		return id
	}
	if path == "" {
		return b.ensureRoot()
	}
	id := uuid.NewString()
	f := models.Folder{
		ID:         id,
		OrgID:      b.orgID,
		ParentID:   b.parentID(parentOf(path)),
		Name:       lastSegment(path),
		IconKind:   models.IconKindLucide,
		IconRef:    "folder",
		VPNMode:    models.VPNModeInherit,
		RowVersion: 1,
		UpdatedAt:  b.now,
		CreatedAt:  b.now,
	}
	b.addFolder(f, path)
	return id
}

func (b *planBuilder) ensureRoot() string {
	if b.rootID != "" {
		return b.rootID
	}
	if id, ok := b.pathToID[""]; ok {
		b.rootID = id
		return id
	}
	for _, f := range b.plan.Folders {
		if isRoot(f) && (strings.EqualFold(f.Name, "Connections") || strings.EqualFold(f.Name, "Private")) {
			b.rootID = f.ID
			b.pathToID[""] = f.ID
			return b.rootID
		}
	}
	id := uuid.NewString()
	f := models.Folder{
		ID:         id,
		OrgID:      b.orgID,
		Name:       "Connections",
		IconKind:   models.IconKindLucide,
		IconRef:    "folder",
		VPNMode:    models.VPNModeInherit,
		RowVersion: 1,
		UpdatedAt:  b.now,
		CreatedAt:  b.now,
	}
	b.addFolder(f, "")
	b.rootID = id
	b.pathToID[""] = id
	return id
}

// folderFullPath is the catalog path for a group. RDM uses Group as the full
// path (…\Name) or as the parent path (empty at vault root).
func folderFullPath(c Connection, pathToID map[string]string) string {
	group := normalizePath(c.Group)
	name := strings.TrimSpace(c.Name)
	if group == "" {
		return name
	}
	if strings.EqualFold(lastSegment(group), name) {
		return group
	}
	if pathToID != nil {
		if _, ok := pathToID[group]; ok {
			return group + `\` + name
		}
	}
	return group
}

func connectionItem(orgID, folderID string, c Connection, now time.Time) (models.Item, bool) {
	item := models.Item{
		ID:         c.ID,
		OrgID:      orgID,
		FolderID:   folderID,
		Name:       c.Name,
		VPNMode:    sessionVPNMode(c.VPN),
		RowVersion: 1,
		UpdatedAt:  now,
		CreatedAt:  now,
	}
	switch c.ConnectionType {
	case rdmRDP:
		host, port := splitHostPort(c.Url, 3389)
		item.Type = models.ItemTypeRDP
		item.Settings = mustJSON(models.RDPSettings{
			Host: host, Port: port, VaultSearch: strings.TrimSpace(c.CredentialPrivateVaultSearchString),
		})
	case rdmSSH:
		item.Type = models.ItemTypeSSH
		host, port, user := "", 22, ""
		if c.Terminal != nil {
			host = c.Terminal.Host
			if c.Terminal.HostPort > 0 {
				port = c.Terminal.HostPort
			}
			user = c.Terminal.Username
		}
		item.Settings = mustJSON(models.SSHSettings{
			Host: host, Port: port, Username: user,
			VaultSearch: strings.TrimSpace(c.CredentialPrivateVaultSearchString),
		})
	case rdmWeb:
		item.Type = models.ItemTypeWeb
		item.Settings = mustJSON(models.WebSettings{URL: c.WebBrowserUrl})
	case rdmCredential:
		item.Type = models.ItemTypeCredential
		item.VPNMode = models.VPNModeNone
		item.Settings = mustJSON(credentialSettings(c))
	case rdmSync:
		item.Type = models.ItemTypeSync
		item.VPNMode = models.VPNModeNone
		item.Settings = mustJSON(sanitizedSync(c.Sync))
	default:
		return models.Item{}, false
	}
	return item, true
}

func sessionVPNMode(vpn *VPN) models.VPNMode {
	if vpn == nil {
		return models.VPNModeInherit
	}
	if vpn.Mode == rdmVPNInherited || vpn.Mode == 0 {
		return models.VPNModeInherit
	}
	return models.VPNModeInherit
}

func folderVPNItem(orgID, folderID string, c Connection, now time.Time) (models.Item, bool) {
	if c.VPN == nil || c.VPN.AddOn == nil || c.VPN.AddOn.CompressedProperties == "" {
		return models.Item{}, false
	}
	settings, name, err := decodeVPNAddon(c.VPN.AddOn.CompressedProperties)
	if err != nil {
		return models.Item{}, false
	}
	if name == "" {
		name = c.Name + " VPN"
	}
	return models.Item{
		ID:         vpnItemID(c.ID),
		OrgID:      orgID,
		FolderID:   folderID,
		Name:       name,
		Type:       models.ItemTypeVPN,
		Settings:   mustJSON(settings),
		VPNMode:    models.VPNModeNone,
		RowVersion: 1,
		UpdatedAt:  now,
		CreatedAt:  now,
	}, true
}

func vpnItemID(folderID string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("remotely-rdm-vpn:"+folderID)).String()
}

func decodeVPNAddon(b64 string) (models.VPNSettings, string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return models.VPNSettings{}, "", err
	}
	xmlBytes, err := inflateRaw(raw)
	if err != nil {
		return models.VPNSettings{}, "", err
	}
	root, err := xmlRootName(xmlBytes)
	if err != nil {
		return models.VPNSettings{}, "", err
	}
	switch root {
	case "WireGuardVPNConfiguration":
		var wg wireGuardXML
		if err := xml.Unmarshal(xmlBytes, &wg); err != nil {
			return models.VPNSettings{}, "", err
		}
		return models.VPNSettings{
			Provider:      "wireguard",
			ConfigName:    wg.TunnelName,
			Endpoint:      wg.peerEndpoint(),
			Addresses:     wg.Addresses,
			DNS:           wg.DNS,
			AllowedIPs:    wg.peerAllowedIPs(),
			PrivateKey:    strings.TrimSpace(wg.PrivateKey),
			PeerPublicKey: wg.peerPublicKey(),
			PresharedKey:  wg.peerPSK(),
			Keepalive:     wg.peerKeepalive(),
		}, wg.TunnelName, nil
	case "SonicWallNetExtenderConfiguration":
		var sw sonicWallXML
		if err := xml.Unmarshal(xmlBytes, &sw); err != nil {
			return models.VPNSettings{}, "", err
		}
		return models.VPNSettings{
			Provider:   "sonicwall",
			ConfigName: sw.Server,
			Endpoint:   sw.Server,
			Username:   sw.UserName,
		}, sw.Server, nil
	default:
		return models.VPNSettings{}, "", fmt.Errorf("unsupported vpn addon %s", root)
	}
}

func inflateRaw(raw []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(raw))
	defer r.Close()
	return io.ReadAll(r)
}

func xmlRootName(b []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		if se, ok := tok.(xml.StartElement); ok {
			return se.Name.Local, nil
		}
	}
}

type wireGuardXML struct {
	Addresses  []string    `xml:"Addresses>string"`
	DNS        []string    `xml:"DNS>string"`
	TunnelName string      `xml:"TunnelName"`
	PrivateKey string      `xml:"PrivateKey"`
	Peers      []wgPeerXML `xml:"Peers>WireGuardVPNPeer"`
}

type wgPeerXML struct {
	Endpoint            string   `xml:"Endpoint"`
	AllowedIPs          []string `xml:"AllowedIPs>string"`
	PublicKey           string   `xml:"PublicKey"`
	PresharedKey        string   `xml:"PresharedKey"`
	PersistentKeepalive int      `xml:"PersistentKeepalive"`
}

func (w wireGuardXML) peerEndpoint() string {
	if len(w.Peers) == 0 {
		return ""
	}
	return w.Peers[0].Endpoint
}

func (w wireGuardXML) peerAllowedIPs() []string {
	if len(w.Peers) == 0 {
		return nil
	}
	return w.Peers[0].AllowedIPs
}

func (w wireGuardXML) peerPublicKey() string {
	if len(w.Peers) == 0 {
		return ""
	}
	return strings.TrimSpace(w.Peers[0].PublicKey)
}

func (w wireGuardXML) peerPSK() string {
	if len(w.Peers) == 0 {
		return ""
	}
	return strings.TrimSpace(w.Peers[0].PresharedKey)
}

func (w wireGuardXML) peerKeepalive() int {
	if len(w.Peers) == 0 {
		return 0
	}
	return w.Peers[0].PersistentKeepalive
}

type sonicWallXML struct {
	Server   string `xml:"Server"`
	UserName string `xml:"UserName"`
}

func credentialSettings(c Connection) models.CredentialSettings {
	cs := models.CredentialSettings{
		Kind:        models.CredKindPassword,
		VaultSearch: strings.TrimSpace(c.CredentialPrivateVaultSearchString),
	}
	if c.Credentials == nil {
		return cs
	}
	cs.Username = c.Credentials.username()
	cs.PublicKey = strings.TrimSpace(c.Credentials.PublicKey)
	cs.Password = plaintextSecret(c.Credentials.Password)
	cs.PrivateKey = plaintextSecret(c.Credentials.PrivateKey)
	cs.Passphrase = plaintextSecret(c.Credentials.Passphrase)
	if c.Credentials.CredentialType == rdmCredSSHKey || cs.PublicKey != "" || cs.PrivateKey != "" {
		cs.Kind = models.CredKindSSHKey
	}
	return cs
}

// plaintextSecret keeps PEM keys; RDM ciphertext and Safe* blobs are skipped.
func plaintextSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "BEGIN") && strings.Contains(s, "KEY") {
		return s
	}
	return ""
}

func sanitizedSync(raw json.RawMessage) map[string]interface{} {
	out := map[string]interface{}{"rdm_type": "bitwarden-sync"}
	if len(raw) == 0 {
		return out
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return out
	}
	for _, k := range []string{"BitwardenCustomUrl", "DestinationGroup", "BitwardenClientID", "BitwardenCollectionIDs", "BitwardenOrganizationIDs", "SyncType", "AutomaticSync"} {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

func folderIcon(d *GroupDetails) string {
	if d == nil {
		return "folder"
	}
	switch d.GroupType {
	case 7:
		return "building-2"
	case 1:
		return "map-pin"
	case 4:
		return "server"
	case 5:
		return "monitor"
	default:
		return "folder"
	}
}

func normalizePath(p string) string {
	return strings.Trim(strings.TrimSpace(p), `\`)
}

func lastSegment(path string) string {
	path = normalizePath(path)
	i := strings.LastIndex(path, `\`)
	if i < 0 {
		return path
	}
	return path[i+1:]
}

func parentOf(path string) string {
	i := strings.LastIndex(path, `\`)
	if i <= 0 {
		return ""
	}
	return path[:i]
}

func splitHostPort(host string, def int) (string, int) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", def
	}
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i+1:], "]") && !strings.Contains(host, "://") {
		if p, err := parsePort(host[i+1:]); err == nil {
			return host[:i], p
		}
	}
	return host, def
}

func parsePort(s string) (int, error) {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not a port")
		}
		n = n*10 + int(r-'0')
	}
	if n <= 0 || n > 65535 {
		return 0, fmt.Errorf("port range")
	}
	return n, nil
}

func mustJSON(v interface{}) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func itoa(n int) string {
	return fmt.Sprintf("%d", n)
}
