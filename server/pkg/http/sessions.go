package http

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"
)

func (h *Handlers) ListSessions(w http.ResponseWriter, r *http.Request) {
	if h.sessions.List == nil {
		_ = json.NewEncoder(w).Encode([]any{})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.sessions.List())
}

func (h *Handlers) CloseSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "sessionID")
	if h.sessions.Close != nil {
		_ = h.sessions.Close(id)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) SessionWS(w http.ResponseWriter, r *http.Request) {
	if h.sessions.WS == nil {
		http.Error(w, "embedded sessions are desktop-only", 403)
		return
	}
	h.sessions.WS(w, r, chi.URLParam(r, "sessionID"))
}
