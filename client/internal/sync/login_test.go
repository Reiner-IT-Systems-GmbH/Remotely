package sync

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/login" {
			t.Errorf("path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"token": "tok",
			"user":  map[string]any{"id": "u1", "email": "admin@localhost", "display_name": "Admin", "is_admin": true},
		})
	}))
	defer srv.Close()
	got, err := Login(context.Background(), srv.URL, "admin@localhost", "admin", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != "tok" || got.User.ID != "u1" {
		t.Fatalf("%+v", got)
	}
}

func TestLoginUnauthorized(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := Login(context.Background(), srv.URL, "x", "y", "")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestPushOutboxEmptyPayload(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sync/push" {
			t.Errorf("path %s", r.URL.Path)
		}
		var entries []models.ItemOutboxEntry
		if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
			t.Errorf("decode: %v", err)
			http.Error(w, err.Error(), 400)
			return
		}
		if len(entries) != 1 || entries[0].Operation != "delete" {
			t.Errorf("entries %+v", entries)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	e := New(srv.URL, "tok")
	if err := e.PushOutbox(context.Background(), []models.ItemOutboxEntry{
		{ID: "1", ItemID: "gone", Operation: "delete"},
	}); err != nil {
		t.Fatal(err)
	}
}
