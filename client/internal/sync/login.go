package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type RemoteUser struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	IsAdmin     bool   `json:"is_admin"`
}

type LoginResponse struct {
	Token string     `json:"token"`
	User  RemoteUser `json:"user"`
}

func Login(ctx context.Context, serverURL, email, password, totp string) (*LoginResponse, error) {
	serverURL = strings.TrimRight(serverURL, "/")
	body, _ := json.Marshal(map[string]string{
		"email": email, "password": password, "totp": totp,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/api/login", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("server unreachable (%s): %w", serverURL, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusUnauthorized {
		if bytes.Contains(raw, []byte("totp_required")) {
			return nil, fmt.Errorf("TOTP code required")
		}
		return nil, fmt.Errorf("server login failed — check email and password")
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("login %s: %s", resp.Status, raw)
	}
	var out LoginResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out.Token == "" || out.User.ID == "" {
		return nil, fmt.Errorf("login: empty server response")
	}
	return &out, nil
}
