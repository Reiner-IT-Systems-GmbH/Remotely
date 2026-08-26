package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/web/templates"
)

// DatasourceAPI is implemented by the desktop client.
type DatasourceAPI struct {
	List        func() ([]models.Datasource, string, error)
	Save        func(models.Datasource) (models.Datasource, error)
	Delete      func(id string) error
	Connect     func(ctx context.Context, id, password, totp string) error
	Sync        func(ctx context.Context, id string) error
	OpenOffline func(ctx context.Context, id string) error
	Activate    func(ctx context.Context, id string) error
}

func (h *Handlers) loginPath() string {
	if h.caps().Desktop {
		return "/datasources"
	}
	return "/login"
}

func (h *Handlers) optionalClaims(r *http.Request) *auth.Claims {
	token := extractToken(r)
	if token == "" {
		return nil
	}
	c, err := h.auth.ParseToken(token)
	if err != nil {
		return nil
	}
	return c
}

func (h *Handlers) DatasourcesPage(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil {
		http.NotFound(w, r)
		return
	}
	items, active, err := h.datasources.List()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	for i := range items {
		items[i].Active = items[i].ID == active
	}
	data := templates.DatasourcesData{Items: items, Error: r.URL.Query().Get("error"), Notice: r.URL.Query().Get("ok")}
	if unlock := strings.TrimSpace(r.URL.Query().Get("unlock")); unlock != "" {
		data.AutoUnlockID = unlock
	} else {
		for _, it := range items {
			if it.Active && !it.Unlocked {
				data.AutoUnlockID = it.ID
				break
			}
		}
	}
	if claims := h.optionalClaims(r); claims != nil {
		dest := "/settings#datasource"
		if raw := r.URL.RawQuery; raw != "" {
			dest = "/settings?" + raw + "#datasource"
		}
		http.Redirect(w, r, dest, http.StatusSeeOther)
		return
	}
	templates.DatasourcesPage(data).Render(r.Context(), w)
}

func (h *Handlers) DatasourceSave(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	_, err := h.datasources.Save(models.Datasource{
		ID:        r.FormValue("id"),
		Name:      r.FormValue("name"),
		ServerURL: r.FormValue("server_url"),
		Email:     r.FormValue("email"),
		VaultURL:  r.FormValue("vault_url"),
	})
	if err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?ok="+urlQuery("saved")+"#datasource", http.StatusSeeOther)
}

func (h *Handlers) DatasourceDelete(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil {
		http.NotFound(w, r)
		return
	}
	if err := h.datasources.Delete(chi.URLParam(r, "id")); err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?ok="+urlQuery("deleted")+"#datasource", http.StatusSeeOther)
}

func (h *Handlers) DatasourceConnect(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	id := chi.URLParam(r, "id")
	password := r.FormValue("password")
	totp := r.FormValue("totp")
	var err error
	if r.FormValue("offline") == "1" && h.datasources.OpenOffline != nil {
		err = h.datasources.OpenOffline(r.Context(), id)
	} else {
		err = h.datasources.Connect(r.Context(), id, password, totp)
	}
	if err != nil {
		http.Redirect(w, r, h.datasourceResultURL(r, id, err.Error(), ""), http.StatusSeeOther)
		return
	}
	items, _, err := h.datasources.List()
	if err != nil {
		http.Redirect(w, r, h.datasourceResultURL(r, id, err.Error(), ""), http.StatusSeeOther)
		return
	}
	var email string
	for _, it := range items {
		if it.ID == id {
			email = it.Email
			break
		}
	}
	if password == "" {
		http.Redirect(w, r, h.datasourceResultURL(r, id, "password required for local session", ""), http.StatusSeeOther)
		return
	}
	token, user, err := h.auth.Login(r.Context(), email, password, "")
	if err != nil {
		http.Redirect(w, r, h.datasourceResultURL(r, id, "local session: "+err.Error(), ""), http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "remotely_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400})
	_ = h.audit.Log(r.Context(), user.ID, "datasource.connect", id, user.Email+" "+email, h.device())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handlers) DatasourceActivate(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil {
		http.NotFound(w, r)
		return
	}
	_ = r.ParseForm()
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		id = chi.URLParam(r, "id")
	}
	if h.datasources.Activate != nil {
		if err := h.datasources.Activate(r.Context(), id); err != nil {
			http.Redirect(w, r, h.datasourceResultURL(r, id, err.Error(), ""), http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handlers) DatasourceSync(w http.ResponseWriter, r *http.Request) {
	if h.datasources == nil || h.datasources.Sync == nil {
		http.NotFound(w, r)
		return
	}
	id := chi.URLParam(r, "id")
	if err := h.datasources.Sync(r.Context(), id); err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?ok="+urlQuery("synced")+"#datasource", http.StatusSeeOther)
}

func (h *Handlers) APILogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
		TOTP     string `json:"totp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	token, user, err := h.auth.Login(r.Context(), req.Email, req.Password, req.TOTP)
	if err == auth.ErrTOTPRequired {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "totp_required"})
		return
	}
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"token": token,
		"user": map[string]any{
			"id":           user.ID,
			"email":        user.Email,
			"display_name": user.DisplayName,
			"is_admin":     user.IsAdmin,
		},
	})
}

func urlQuery(s string) string {
	if len(s) > 700 {
		s = s[:700]
	}
	return url.QueryEscape(s)
}

// datasourceResultURL keeps unlock errors on the page the user actually sees.
// /datasources immediately redirects signed-in users to Settings, so a bare
// /datasources?error=… would drop the message.
func (h *Handlers) datasourceResultURL(r *http.Request, id, errMsg, okMsg string) string {
	base := "/datasources"
	hash := ""
	if r != nil && h.optionalClaims(r) != nil {
		base = "/settings"
		hash = "#datasource"
	}
	q := url.Values{}
	if errMsg != "" {
		if len(errMsg) > 700 {
			errMsg = errMsg[:700]
		}
		q.Set("error", errMsg)
	}
	if okMsg != "" {
		q.Set("ok", okMsg)
	}
	if id != "" && errMsg != "" {
		q.Set("unlock", id)
	}
	if enc := q.Encode(); enc != "" {
		base += "?" + enc
	}
	return base + hash
}
