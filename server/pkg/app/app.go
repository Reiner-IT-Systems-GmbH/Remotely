package app

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/rhw/remotely/server/pkg/audit"
	"github.com/rhw/remotely/server/pkg/auth"
	remotelyhttp "github.com/rhw/remotely/server/pkg/http"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
	"github.com/rhw/remotely/server/pkg/sync"
	"github.com/rhw/remotely/server/pkg/term"
	"github.com/rhw/remotely/server/pkg/vault"
)

type Config struct {
	Addr         string
	Capabilities models.Capabilities
	CapsFn       func() models.Capabilities
	DeviceID     string
	VaultURL     string
	TrustProxy   bool
	Connect      func(ctx context.Context, itemID string) (sessionID string, err error)
	Disconnect   func(ctx context.Context) error
	Datasources  *remotelyhttp.DatasourceAPI
	Terminal     *term.Hub
	VaultRemote  *remotelyhttp.VaultRemoteAPI
}

type App struct {
	Store    store.Store
	Auth     *auth.Service
	Audit    *audit.Logger
	Sync     *sync.Service
	Vault    *vault.Client
	Config   Config
	staticFS fs.FS
}

func New(st store.Store, cfg Config, staticFS fs.FS) *App {
	vaultURL := cfg.VaultURL
	if vaultURL == "" {
		vaultURL = os.Getenv("VAULTWARDEN_URL")
	}
	return &App{
		Store:    st,
		Auth:     auth.NewService(st),
		Audit:    audit.NewLogger(st),
		Sync:     sync.NewService(st),
		Vault:    vault.NewClient(vaultURL),
		Config:   cfg,
		staticFS: staticFS,
	}
}

func (a *App) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	timed := middleware.Timeout(3 * time.Minute)
	r.Use(func(next http.Handler) http.Handler {
		limited := timed(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/sessions/") {
				next.ServeHTTP(w, r)
				return
			}
			limited.ServeHTTP(w, r)
		})
	})
	if a.Config.TrustProxy {
		r.Use(middleware.GetHead)
	}

	h := remotelyhttp.NewHandlers(a.Store, a.Auth, a.Audit, a.Sync, a.Vault, a.Config.Capabilities, a.Config.Connect, a.Config.Datasources)
	h.SetLiveCaps(a.Config.CapsFn)
	h.SetDeviceID(a.Config.DeviceID)
	h.SetDisconnect(a.Config.Disconnect)
	if a.Config.Terminal != nil {
		hub := a.Config.Terminal
		h.SetSessions(remotelyhttp.SessionAPI{
			List:  hub.List,
			Get:   hub.GetInfo,
			Close: hub.Close,
			WS:    hub.ServeWS,
		})
	}
	h.SetVaultRemote(a.Config.VaultRemote)

	r.Handle("/static/*", http.StripPrefix("/static/", http.FileServer(http.FS(a.staticFS))))
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	r.Group(func(r chi.Router) {
		r.Get("/login", h.LoginPage)
		r.Post("/login", h.LoginSubmit)
		r.Post("/api/login", h.APILogin)
		if a.Config.Datasources != nil {
			r.Get("/datasources", h.DatasourcesPage)
			r.Post("/datasources", h.DatasourceSave)
			r.Post("/datasources/{id}/connect", h.DatasourceConnect)
			r.Post("/datasources/{id}/delete", h.DatasourceDelete)
			r.Post("/datasources/{id}/sync", h.DatasourceSync)
			r.Post("/datasources/activate", h.DatasourceActivate)
			r.Post("/datasources/{id}/activate", h.DatasourceActivate)
		}
	})

	r.Group(func(r chi.Router) {
		r.Use(h.RequireAuth)
		r.Get("/", h.Dashboard)
		r.Post("/import/rdm", h.ImportRDM)
		r.Get("/folders/{folderID}", h.FolderView)
		r.Post("/folders", h.CreateFolder)
		r.Post("/folders/{folderID}", h.UpdateFolder)
		r.Post("/catalog/delete", h.CatalogDelete)
		r.Get("/items/{itemID}", h.ItemView)
		r.Post("/items", h.CreateItem)
		r.Post("/items/{itemID}", h.UpdateItem)
		r.Post("/items/{itemID}/connect", h.ConnectItem)
		r.Post("/items/{itemID}/bitwarden-sync", h.ItemBitwardenSync)
		r.Get("/sessions", h.ListSessions)
		r.Get("/sessions/{sessionID}/ws", h.SessionWS)
		r.Post("/sessions/{sessionID}/close", h.CloseSession)
		r.Post("/vpn/disconnect", h.DisconnectVPN)
		r.Get("/audit", h.AuditView)
		r.Get("/audit/export.csv", h.AuditExportCSV)
		r.Get("/audit/export.json", h.AuditExportJSON)
		r.Get("/api/search", h.CommandPaletteSearch)
		r.Get("/sync", h.SyncDelta)
		r.Post("/sync/push", h.SyncPush)
		r.Get("/sync/vault", h.SyncVaultGet)
		r.Put("/sync/vault", h.SyncVaultPut)
		r.Get("/settings", h.SettingsPage)
		r.Get("/settings/totp", h.TOTPSetup)
		r.Post("/settings/totp/enable", h.TOTPEnable)
		r.Get("/vault/search", h.VaultSearch)
		r.Get("/vault", h.VaultPage)
		r.Get("/vault/logins", h.VaultLoginsPage)
		r.Get("/vault/shared", h.VaultSharedPage)
		r.Get("/vault/folders/{folderID}", h.PrivateFolderView)
		r.Post("/vault/folders", h.PrivateCreateFolder)
		r.Post("/vault/folders/{folderID}", h.PrivateUpdateFolder)
		r.Post("/vault/catalog/delete", h.CatalogDelete)
		r.Get("/vault/items/{itemID}", h.PrivateItemView)
		r.Post("/vault/items", h.PrivateCreateItem)
		r.Post("/vault/items/{itemID}", h.PrivateUpdateItem)
		r.Post("/vault/items/{itemID}/bitwarden-sync", h.PrivateItemBitwardenSync)
		r.Post("/vault/unlock", h.VaultUnlock)
		r.Post("/vault/bitwarden-sync", h.VaultBitwardenSync)
	})

	return r
}

func (a *App) ListenAndServe(ctx context.Context) error {
	srv := &http.Server{
		Addr:    a.Config.Addr,
		Handler: a.Router(),
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	fmt.Printf("Remotely server listening on %s\n", a.Config.Addr)
	return srv.ListenAndServe()
}
