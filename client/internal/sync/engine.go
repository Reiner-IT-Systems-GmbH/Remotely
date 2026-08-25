package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
)

type Engine struct {
	ServerURL string
	Token     string
	Client    *http.Client
}

func New(serverURL, token string) *Engine {
	return &Engine{
		ServerURL: serverURL,
		Token:     token,
		Client:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (e *Engine) PullSince(ctx context.Context, since time.Time) (*models.SyncDelta, error) {
	u, err := url.Parse(e.ServerURL + "/sync")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if !since.IsZero() {
		q.Set("since", since.UTC().Format(time.RFC3339Nano))
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.Token)
	resp, err := e.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("sync pull: %s %s", resp.Status, body)
	}
	var delta models.SyncDelta
	if err := json.NewDecoder(resp.Body).Decode(&delta); err != nil {
		return nil, err
	}
	return &delta, nil
}

func (e *Engine) PushOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error {
	b, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.ServerURL+"/sync/push", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+e.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("sync push: %s %s", resp.Status, body)
	}
	return nil
}

func (e *Engine) PullVault(ctx context.Context) (*models.VaultSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.ServerURL+"/sync/vault", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.Token)
	resp, err := e.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault pull: %s %s", resp.Status, body)
	}
	var snap models.VaultSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func (e *Engine) PushVault(ctx context.Context, snap *models.VaultSnapshot) error {
	if snap == nil {
		return nil
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, e.ServerURL+"/sync/vault", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+e.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("vault push: %s %s", resp.Status, body)
	}
	return nil
}
