package http

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/rhw/remotely/server/pkg/audit"
	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
)

func connectRequest(itemID string, hx bool) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/items/"+itemID+"/connect", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("itemID", itemID)
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	ctx = context.WithValue(ctx, claimsKey{}, &auth.Claims{UserID: "u1", Email: "a@b.c"})
	r = r.WithContext(ctx)
	if hx {
		r.Header.Set("HX-Request", "true")
	}
	return r
}

func TestConnectItemHXErrorTriggersWithoutRedirect(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{
		store:        st,
		audit:        audit.NewLogger(st),
		capabilities: models.Capabilities{Connect: true},
		connect: func(context.Context, string) (string, error) {
			return "", errors.New("RDP password is empty")
		},
	}
	w := httptest.NewRecorder()
	h.ConnectItem(w, connectRequest("it1", true))
	if w.Code == http.StatusSeeOther {
		t.Fatal("HTMX connect error must not redirect — busy overlay stays")
	}
	if w.Code >= 400 {
		t.Fatalf("HTMX ignores HX-Trigger on 4xx, got %d", w.Code)
	}
	trig := w.Header().Get("HX-Trigger")
	if !strings.Contains(trig, "sessionError") || !strings.Contains(trig, "RDP password is empty") {
		t.Fatalf("HX-Trigger %s", trig)
	}
}

func TestConnectItemHXNoSessionSignalsDone(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{
		store:        st,
		audit:        audit.NewLogger(st),
		capabilities: models.Capabilities{Connect: true},
		connect:      func(context.Context, string) (string, error) { return "", nil },
	}
	w := httptest.NewRecorder()
	h.ConnectItem(w, connectRequest("it1", true))
	if w.Code == http.StatusSeeOther {
		t.Fatal("HTMX RDP/VPN connect must not redirect — busy overlay stays")
	}
	if !strings.Contains(w.Header().Get("HX-Trigger"), "connectDone") {
		t.Fatalf("HX-Trigger %s", w.Header().Get("HX-Trigger"))
	}
}

func TestConnectItemHXNeedCredentials(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{
		store:        st,
		capabilities: models.Capabilities{Connect: true},
		connect: func(ctx context.Context, itemID string) (string, error) {
			return "", &connect.NeedCredentialsError{ItemID: itemID, Kind: "rdp", Host: "10.0.0.1", Username: "kunde@example.com"}
		},
	}
	w := httptest.NewRecorder()
	h.ConnectItem(w, connectRequest("it1", true))
	if w.Code >= 400 {
		t.Fatalf("code %d", w.Code)
	}
	trig := w.Header().Get("HX-Trigger")
	if !strings.Contains(trig, "needCredentials") || !strings.Contains(trig, "10.0.0.1") {
		t.Fatalf("HX-Trigger %s", trig)
	}
	if strings.Contains(trig, "kunde@example.com") {
		t.Fatal("sign-in prompt must not prefill a resolved username")
	}
	if strings.Contains(trig, "sessionError") {
		t.Fatal("missing credentials must open the prompt, not an error banner")
	}
}

func TestConnectItemPassesPrompt(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	var got connect.Prompt
	h := &Handlers{
		store:        st,
		audit:        audit.NewLogger(st),
		capabilities: models.Capabilities{Connect: true},
		connect: func(ctx context.Context, itemID string) (string, error) {
			got = connect.PromptFrom(ctx)
			return "", nil
		},
	}
	r := connectRequest("it1", true)
	body := "connect_username=jane&connect_password=secret"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	w := httptest.NewRecorder()
	h.ConnectItem(w, r)
	if got.Username != "jane" || got.Password != "secret" {
		t.Fatalf("prompt %+v", got)
	}
}

func TestConnectItemBrowserErrorRedirects(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{
		store:        st,
		capabilities: models.Capabilities{Connect: true},
		connect: func(context.Context, string) (string, error) {
			return "", errors.New("RDP password is empty")
		},
	}
	w := httptest.NewRecorder()
	h.ConnectItem(w, connectRequest("it1", false))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("code %d", w.Code)
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=") {
		t.Fatalf("Location %s", loc)
	}
}
