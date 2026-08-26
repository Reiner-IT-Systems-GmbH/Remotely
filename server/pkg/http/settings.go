package http

import (
	"net/http"

	"github.com/rhw/remotely/server/web/templates"
)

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
				Error: r.URL.Query().Get("ds_error"), Notice: r.URL.Query().Get("ds_ok"),
			}
			for _, it := range items {
				if it.Active && !it.Unlocked {
					page.Datasources.AutoUnlockID = it.ID
					break
				}
			}
		}
	}
	h.renderShell(r, "Settings", "settings", templates.RenderToString(templates.SettingsContent(page)), "", "").Render(r.Context(), w)
}
