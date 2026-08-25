package app_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/rhw/remotely/server/pkg/app"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/web"
)

func TestAPILogin(t *testing.T) {
	st, err := sqlstore.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.EnsureDevAdmin(t.Context()); err != nil {
		t.Fatal(err)
	}
	staticFS, err := fs.Sub(web.Static, "static")
	if err != nil {
		t.Fatal(err)
	}
	h := app.New(st, app.Config{Addr: ":0"}, staticFS).Router()
	body, _ := json.Marshal(map[string]string{"email": "admin@localhost", "password": "admin"})
	req := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Token string `json:"token"`
		User  struct {
			Email string `json:"email"`
		} `json:"user"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Token == "" || out.User.Email != "admin@localhost" {
		t.Fatalf("%+v", out)
	}
}
