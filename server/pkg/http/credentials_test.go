package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/rhw/remotely/server/pkg/audit"
	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/vault"
)

func TestItemFromFormCredentialModes(t *testing.T) {
	search := itemFromForm(formReq(url.Values{
		"type": {"ssh"}, "host": {"10.0.0.1"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"Jump"},
		"credential_mode": {"search"}, "vault_search": {"#ARCNET_SSH"},
	}))
	var raw map[string]interface{}
	_ = json.Unmarshal(search.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeSearch || raw["vault_search"] != "#ARCNET_SSH" {
		t.Fatalf("search %+v", raw)
	}
	if search.CredentialCipherID != nil {
		t.Fatal("search must not keep a cipher id")
	}

	static := itemFromForm(formReq(url.Values{
		"type": {"ssh"}, "host": {"10.0.0.1"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"Jump"},
		"credential_mode": {"static"}, "username": {"root"}, "password": {"pw"},
	}))
	_ = json.Unmarshal(static.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeStatic || raw["username"] != "root" || raw["password"] != "pw" {
		t.Fatalf("static %+v", raw)
	}
	if static.CredentialCipherID != nil {
		t.Fatal("static must not keep a cipher id")
	}

	linked := itemFromForm(formReq(url.Values{
		"type": {"rdp"}, "host": {"dc"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"DC"},
		"credential_mode": {"linked"}, "credential_cipher_id": {"cipher-9"}, "vault_search": {"ARCNET_SSH"},
	}))
	_ = json.Unmarshal(linked.Settings, &raw)
	if raw["credential_mode"] != vault.CredModeLinked || raw["vault_search"] != "ARCNET_SSH" {
		t.Fatalf("linked %+v", raw)
	}
	if linked.CredentialCipherID == nil || *linked.CredentialCipherID != "cipher-9" {
		t.Fatalf("linked cipher %+v", linked.CredentialCipherID)
	}

	cred := itemFromForm(formReq(url.Values{
		"type": {"credential"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"#ARCNET_SSH"},
		"cred_kind": {"ssh_key"}, "username": {"arcnet"}, "public_key": {"ssh-ed25519 AAAA"}, "private_key": {"-----BEGIN OPENSSH PRIVATE KEY-----\nxxx\n"},
	}))
	_ = json.Unmarshal(cred.Settings, &raw)
	if raw["kind"] != "ssh_key" || raw["username"] != "arcnet" || raw["public_key"] != "ssh-ed25519 AAAA" {
		t.Fatalf("credential %+v", raw)
	}
	if raw["private_key"] == nil || cred.VPNMode != "none" {
		t.Fatalf("credential secrets/vpn %+v %s", raw, cred.VPNMode)
	}

	pref := itemFromForm(formReq(url.Values{
		"type": {"credential"}, "org_id": {"o"}, "folder_id": {"f"}, "name": {"#ARCNET_SSH"},
		"cred_kind": {"ssh_key"}, "username": {""}, "private_key": {""},
		"cred_username": {"arcnet"}, "cred_public_key": {"ssh-ed25519 AAAA"},
		"cred_private_key": {"-----BEGIN OPENSSH PRIVATE KEY-----\nxxx\n"},
	}))
	_ = json.Unmarshal(pref.Settings, &raw)
	if raw["username"] != "arcnet" || raw["private_key"] == nil {
		t.Fatalf("cred_* fields must win over empty session fields %+v", raw)
	}
}

func formReq(v url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestVaultSearchIncludesCatalogWhenVaultLocked(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "search.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	user, err := st.EnsureDevAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(context.Background())
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	folders, err := st.ListFolders(context.Background(), orgs[0].ID)
	if err != nil || len(folders) == 0 {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateItem(context.Background(), &models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, OwnerUserID: &user.ID, FolderID: folders[0].ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key"}`), VPNMode: models.VPNModeNone,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(st, nil, nil, nil, vault.NewClient(""), models.Capabilities{VaultUnlock: true}, nil, nil)
	req := httptest.NewRequest(http.MethodGet, "/vault/search?q=%23ARCNET_SSH", nil)
	rec := httptest.NewRecorder()
	h.VaultSearch(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "#ARCNET_SSH") || !strings.Contains(body, "catalog") {
		t.Fatalf("expected catalog hit, got %s", body)
	}
	if strings.Contains(body, "Unlock the personal vault first") {
		t.Fatal("locked vault must not hide catalog results")
	}
}

func TestPrivateUpdateCredentialEnqueuesOutbox(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "upd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	user, err := st.EnsureDevAdmin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	orgs, err := st.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		t.Fatal(err)
	}
	root, err := st.EnsurePrivateRoot(ctx, orgs[0].ID, user.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreateItem(ctx, &models.Item{
		ID: "cred-ssh", OrgID: orgs[0].ID, OwnerUserID: &user.ID, FolderID: root.ID,
		Name: "#ARCNET_SSH", Type: models.ItemTypeCredential,
		Settings: []byte(`{"kind":"ssh_key","public_key":"ssh-ed25519 AAAA"}`),
		VPNMode: models.VPNModeNone, RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	h := NewHandlers(st, nil, audit.NewLogger(st), nil, vault.NewClient(""), models.Capabilities{Offline: true}, nil, nil)
	form := url.Values{
		"org_id": {orgs[0].ID}, "folder_id": {root.ID}, "row_version": {"1"},
		"name": {"#ARCNET_SSH"}, "type": {"credential"}, "cred_kind": {"ssh_key"},
		"cred_username": {"arcnet"}, "cred_public_key": {"ssh-ed25519 AAAA"},
		"cred_private_key": {"-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n"},
	}
	req := httptest.NewRequest(http.MethodPost, "/vault/items/cred-ssh", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("itemID", "cred-ssh")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	req = req.WithContext(context.WithValue(req.Context(), claimsKey{}, &auth.Claims{UserID: user.ID, Email: user.Email, IsAdmin: true}))
	rec := httptest.NewRecorder()
	h.PrivateUpdateItem(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}

	got, err := st.GetItem(ctx, "cred-ssh")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]interface{}
	_ = json.Unmarshal(got.Settings, &raw)
	if raw["username"] != "arcnet" || raw["private_key"] == nil {
		t.Fatalf("saved settings %+v", raw)
	}
	if got.RowVersion != 2 {
		t.Fatalf("row_version %d", got.RowVersion)
	}

	entries, err := st.ListItemOutbox(ctx)
	if err != nil || len(entries) != 1 || entries[0].Operation != "item.upsert" {
		t.Fatalf("outbox %+v %v", entries, err)
	}
	var payload models.Item
	if err := json.Unmarshal(entries[0].Payload, &payload); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(payload.Settings, &raw)
	if raw["private_key"] == nil || raw["username"] != "arcnet" {
		t.Fatalf("outbox payload %+v", raw)
	}
	if payload.RowVersion != 2 {
		t.Fatalf("outbox row_version %d", payload.RowVersion)
	}
}
