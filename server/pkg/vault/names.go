package vault

import "strings"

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
	lower := strings.ToLower(strings.TrimSpace(want))
	if lower == "" {
		return nil
	}
	var partial *Hit
	for i := range hits {
		h := hits[i]
		name := strings.ToLower(h.Name)
		if name == lower {
			return &h
		}
		if partial == nil && (strings.Contains(name, lower) || strings.Contains(lower, name)) {
			cp := h
			partial = &cp
		}
	}
	return partial
}

func (c *Client) FindLoginByName(name string) *Hit {
	if c == nil || !c.Unlocked() {
		return nil
	}
	for _, key := range VaultNameCandidates(name) {
		if h := matchHit(c.SearchPersonal(key), key); h != nil {
			return h
		}
		if h := matchHit(c.SearchShared(key), key); h != nil {
			return h
		}
	}
	return nil
}
