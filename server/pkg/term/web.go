package term

import (
	"fmt"
	"net/url"
	"strings"
)

// ParseWebURL accepts http(s) URLs, adding https:// when the scheme is omitted.
func ParseWebURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("url required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid web url")
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid web url")
	}
	if strings.ContainsAny(u.Host, " \t\r\n") {
		return nil, fmt.Errorf("invalid web url")
	}
	return u, nil
}
