package connect

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/rhw/remotely/server/pkg/models"
)

// LooksLikeWireGuard reports whether raw looks like a wg-quick config.
func LooksLikeWireGuard(raw string) bool {
	s := strings.ToLower(raw)
	return strings.Contains(s, "[interface]") && (strings.Contains(s, "privatekey") || strings.Contains(s, "[peer]"))
}

// ParseVPNForm builds VPN settings from the folder/entry editor.
// An empty config paste keeps secrets and structured fields from existing.
func ParseVPNForm(provider, configName, configText string, existing models.VPNSettings) models.VPNSettings {
	s := existing
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		if s.Provider != "" {
			p = s.Provider
		} else {
			p = "wireguard"
		}
	}
	s.Provider = p
	formName := strings.TrimSpace(configName)
	text := strings.TrimSpace(configText)
	if text == "" {
		if formName != "" {
			s.ConfigName = CatalogVPNName(formName)
		}
		return s
	}
	s.ConfigText = text
	if p == "wireguard" && LooksLikeWireGuard(text) {
		parsed, err := ParseWireGuardConf(text)
		if err == nil {
			if formName == "" && parsed.ConfigName != "" {
				s.ConfigName = parsed.ConfigName
			}
			s.PrivateKey = parsed.PrivateKey
			s.PeerPublicKey = parsed.PeerPublicKey
			s.PresharedKey = parsed.PresharedKey
			s.Endpoint = parsed.Endpoint
			s.Addresses = parsed.Addresses
			s.DNS = parsed.DNS
			s.AllowedIPs = parsed.AllowedIPs
			s.Keepalive = parsed.Keepalive
		}
	}
	if formName != "" {
		s.ConfigName = formName
	}
	s.ConfigName = CatalogVPNName(s.ConfigName)
	return s
}

// ParseWireGuardConf reads a wg-quick .conf (first [Interface] + first [Peer]).
func ParseWireGuardConf(raw string) (models.VPNSettings, error) {
	raw = stripUTF8BOM(raw)
	if !LooksLikeWireGuard(raw) {
		return models.VPNSettings{}, fmt.Errorf("not a WireGuard config")
	}
	s := models.VPNSettings{Provider: "wireguard", ConfigText: strings.TrimSpace(raw)}
	section := ""
	peer := 0
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			if name := tunnelNameFromComment(line); name != "" && s.ConfigName == "" {
				s.ConfigName = name
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if section == "peer" {
				peer++
			}
			continue
		}
		key, val, ok := splitConfLine(line)
		if !ok {
			continue
		}
		switch section {
		case "interface":
			switch key {
			case "privatekey":
				s.PrivateKey = val
			case "address":
				s.Addresses = splitCSV(val)
			case "dns":
				s.DNS = splitCSV(val)
			}
		case "peer":
			if peer > 1 {
				continue
			}
			switch key {
			case "publickey":
				s.PeerPublicKey = val
			case "presharedkey":
				s.PresharedKey = val
			case "endpoint":
				s.Endpoint = val
			case "allowedips":
				s.AllowedIPs = splitCSV(val)
			case "persistentkeepalive":
				if n, err := strconv.Atoi(val); err == nil {
					s.Keepalive = n
				}
			}
		}
	}
	if s.PrivateKey == "" {
		return models.VPNSettings{}, fmt.Errorf("WireGuard config has no PrivateKey")
	}
	return s, nil
}

// FormatWireGuardConf rebuilds a wg-quick config from structured settings.
func FormatWireGuardConf(s models.VPNSettings) string {
	if strings.TrimSpace(s.ConfigText) != "" {
		return strings.TrimSpace(s.ConfigText) + "\n"
	}
	if s.PrivateKey == "" && s.PeerPublicKey == "" && s.Endpoint == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	if s.PrivateKey != "" {
		fmt.Fprintf(&b, "PrivateKey = %s\n", strings.TrimSpace(s.PrivateKey))
	}
	if len(s.Addresses) > 0 {
		fmt.Fprintf(&b, "Address = %s\n", strings.Join(s.Addresses, ", "))
	}
	if len(s.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(s.DNS, ", "))
	}
	b.WriteString("\n[Peer]\n")
	if s.PeerPublicKey != "" {
		fmt.Fprintf(&b, "PublicKey = %s\n", strings.TrimSpace(s.PeerPublicKey))
	}
	if s.PresharedKey != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", strings.TrimSpace(s.PresharedKey))
	}
	if len(s.AllowedIPs) > 0 {
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(s.AllowedIPs, ", "))
	}
	if s.Endpoint != "" {
		fmt.Fprintf(&b, "Endpoint = %s\n", s.Endpoint)
	}
	if s.Keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", s.Keepalive)
	}
	return b.String()
}

func stripUTF8BOM(s string) string {
	return strings.TrimPrefix(s, "\ufeff")
}

func splitConfLine(line string) (key, val string, ok bool) {
	i := strings.IndexByte(line, '=')
	if i < 0 {
		return "", "", false
	}
	key = strings.ToLower(strings.TrimSpace(line[:i]))
	val = strings.TrimSpace(line[i+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func tunnelNameFromComment(line string) string {
	line = strings.TrimLeft(line, "#; \t")
	line = strings.TrimSpace(line)
	for _, prefix := range []string{"Name:", "Tunnel:", "TunnelName:"} {
		if strings.HasPrefix(strings.ToLower(line), strings.ToLower(prefix)) {
			return strings.TrimSpace(line[len(prefix):])
		}
	}
	return ""
}
