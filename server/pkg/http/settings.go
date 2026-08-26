package http

import (
	"net/http"
	"strings"

	"github.com/rhw/remotely/server/web/templates"
)

func firstQuery(r *http.Request, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(r.URL.Query().Get(k)); v != "" {
			return v
		}
	}
	return ""
}

func (h *Handlers) SettingsPage(w http.ResponseWriter, r *http.Request) {
	page := templates.SettingsPage{
		UserEmail: "",
		Desktop:   h.caps().Desktop,
		Host:      r.Host,
		Error:     r.URL.Query().Get("error"),
		Notice:    r.URL.Query().Get("ok"),
	}
	if claims := claimsFrom(r.Context()); claims != nil {
		page.UserEmail = claims.Email
	}
	if h.datasources != nil {
		items, active, err := h.datasources.List()
		if err == nil {
			for i := range items {
				items[i].Active = items[i].ID == active
			}
			page.Datasources = templates.DatasourcesData{
				Items: items, Embedded: true,
				Error:  firstQuery(r, "ds_error", "error"),
				Notice: firstQuery(r, "ds_ok", "ok"),
			}
			if unlock := strings.TrimSpace(r.URL.Query().Get("unlock")); unlock != "" {
				page.Datasources.AutoUnlockID = unlock
			} else {
				for _, it := range items {
					if it.Active && !it.Unlocked {
						page.Datasources.AutoUnlockID = it.ID
						break
					}
				}
			}
		}
	}
	h.renderShell(r, "Settings", "settings", templates.RenderToString(templates.SettingsContent(page)), "", "").Render(r.Context(), w)
}
