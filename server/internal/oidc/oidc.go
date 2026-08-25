package oidc

import "context"

// Provider stub for OIDC integration (Phase 1 scaffold).
type Provider struct {
	Issuer       string
	ClientID     string
	ClientSecret string
}

func (p *Provider) AuthURL(state string) string {
	return p.Issuer + "/authorize?client_id=" + p.ClientID + "&state=" + state
}

func (p *Provider) Exchange(ctx context.Context, code string) (string, error) {
	_ = ctx
	_ = code
	return "oidc-token-stub", nil
}
