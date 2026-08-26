package vault

import "strings"

const (
	CredModeLinked = "linked"
	CredModeStatic = "static"
	CredModeSearch = "search"
)

// NormalizeVaultName strips RDM-style # prefixes for matching (#ARCNET_SSH ≡ ARCNET_SSH).
func NormalizeVaultName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "#")
	return strings.ToLower(strings.TrimSpace(s))
}

// VaultNameCandidates returns lookup keys for RDM-style names (#ARCNET_SSH).
func VaultNameCandidates(q string) []string {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil
	}
	out := []string{q}
	if strings.HasPrefix(q, "#") {
		if t := strings.TrimPrefix(q, "#"); t != "" {
			out = append(out, t)
		}
	} else {
		out = append(out, "#"+q)
	}
	return out
}

func matchHit(hits []Hit, want string) *Hit {
	wantN := NormalizeVaultName(want)
	if wantN == "" {
		return nil
	}
	var prefix, partial *Hit
	for i := range hits {
		h := hits[i]
		name := NormalizeVaultName(h.Name)
		if name == wantN {
			cp := h
			return &cp
		}
		if prefix == nil && strings.HasPrefix(name, wantN) {
			cp := h
			prefix = &cp
		}
		if partial == nil && (strings.Contains(name, wantN) || strings.Contains(wantN, name)) {
			cp := h
			partial = &cp
		}
	}
	if prefix != nil {
		return prefix
	}
	return partial
}

func (c *Client) FindLoginByName(name string) *Hit {
	if c == nil || !c.Unlocked() || strings.TrimSpace(name) == "" {
		return nil
	}
	hits := c.SearchAll(name)
	if h := matchHit(hits, name); h != nil {
		return h
	}
	for _, key := range VaultNameCandidates(name) {
		if h := matchHit(c.SearchAll(key), key); h != nil {
			return h
		}
	}
	return nil
}
