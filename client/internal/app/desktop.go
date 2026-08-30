package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	gosync "sync"
	"time"

	"github.com/google/uuid"

	"github.com/rhw/remotely/client/internal/datasource"
	"github.com/rhw/remotely/client/internal/keychain"
	"github.com/rhw/remotely/client/internal/rdp"
	clsqlite "github.com/rhw/remotely/client/internal/sqlite"
	"github.com/rhw/remotely/client/internal/sync"
	"github.com/rhw/remotely/client/internal/vpn"
	"github.com/rhw/remotely/server/pkg/app"
	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/connect"
	remotelyhttp "github.com/rhw/remotely/server/pkg/http"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/sqlstore"
	"github.com/rhw/remotely/server/pkg/store"
	"github.com/rhw/remotely/server/pkg/term"
	"github.com/rhw/remotely/server/pkg/vault"
	"github.com/rhw/remotely/server/web"
)

type DesktopApp struct {
	ServerURL  string
	Token      string
	Cache      *clsqlite.Cache
	Store      store.Store
	Sources    *datasource.Store
	Keychain   *keychain.Store
	SyncEngine *sync.Engine
	swap       *store.Swap
	vault      *vault.Client
	deviceID   string
	loopCtx    context.Context
	syncStop   context.CancelFunc
	syncMu     gosync.Mutex
	lastSync   *time.Time
	httpSrv    *http.Server
	termHub    *term.Hub

	reachMu     gosync.Mutex
	reachAt     time.Time
	reachOK     bool
	reachCached bool

	sessionMu       gosync.Mutex
	sessionPassword string
	sessionAt       time.Time
	sessionTTL      time.Duration // 0 = until app quit; set via REMOTELY_LOCK_MINUTES
}

func NewDesktop(cachePath string) (*DesktopApp, error) {
	kc := keychain.New("remotely")
	pass, _ := kc.Load("db_pass")
	if pass == "" {
		pass = "dev-cache-key"
		_ = kc.Save("db_pass", pass)
	}
	cache, err := clsqlite.Open(cachePath, pass)
	if err != nil {
		return nil, err
	}
	sources, err := datasource.Open()
	if err != nil {
		return nil, err
	}
	empty, err := sqlstore.Open(filepath.Join(filepath.Dir(cachePath), "empty.catalog.db"))
	if err != nil {
		return nil, err
	}
	swap := store.NewSwap(empty)
	d := &DesktopApp{
		Cache: cache, Store: swap, swap: swap, Sources: sources,
		Keychain: kc, SyncEngine: sync.New("", ""), deviceID: loadOrCreateDeviceID(),
		termHub: term.NewHub(), sessionTTL: sessionTTLFromEnv(),
	}
	d.restoreActiveCatalog()
	if ts, err := cache.LastSync(); err == nil && ts != "" {
		if t, err := time.Parse(time.RFC3339, ts); err == nil {
			d.lastSync = &t
		}
	}
	return d, nil
}

func (d *DesktopApp) Capabilities() models.Capabilities {
	d.expireSessionIfNeeded()
	c := models.Capabilities{
		Desktop: true, Offline: true, VaultUnlock: true, Connect: true, LastSyncedAt: d.lastSync,
		ActiveVPN: vpn.ActiveName(), SessionUnlocked: d.hasSessionPassword(),
	}
	if d.vault != nil {
		c.VaultUnlocked = d.vault.Unlocked()
	}
	if d.ServerURL != "" {
		c.ServerDown = d.cachedServerDown()
	}
	return c
}

func sessionTTLFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("REMOTELY_LOCK_MINUTES"))
	if raw == "" {
		return 0 // until app close
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Minute
}

func (d *DesktopApp) rememberSession(password string) {
	d.sessionMu.Lock()
	d.sessionPassword = password
	d.sessionAt = time.Now()
	d.sessionMu.Unlock()
}

func (d *DesktopApp) clearSession() {
	d.sessionMu.Lock()
	d.sessionPassword = ""
	d.sessionAt = time.Time{}
	d.sessionMu.Unlock()
	if d.vault != nil {
		d.vault.Lock()
	}
}

func (d *DesktopApp) hasSessionPassword() bool {
	d.expireSessionIfNeeded()
	d.sessionMu.Lock()
	defer d.sessionMu.Unlock()
	return d.sessionPassword != ""
}

func (d *DesktopApp) sessionPasswordCopy() string {
	d.expireSessionIfNeeded()
	d.sessionMu.Lock()
	defer d.sessionMu.Unlock()
	return d.sessionPassword
}

func (d *DesktopApp) expireSessionIfNeeded() {
	d.sessionMu.Lock()
	ttl := d.sessionTTL
	at := d.sessionAt
	d.sessionMu.Unlock()
	if ttl <= 0 || at.IsZero() {
		return
	}
	if time.Since(at) > ttl {
		d.clearSession()
	}
}

func (d *DesktopApp) autoUnlockVault(ctx context.Context, email, password string) {
	if d.unlockVaultLocal(ctx, email, password) {
		return
	}
	if d.vault == nil || password == "" {
		return
	}
	if remote, err := d.PullRemoteVault(ctx); err == nil && remote != nil && remote.ProtectedKey != "" {
		if err := d.vault.UnlockFromSnapshot(remote, password); err != nil {
			log.Printf("vault snapshot unlock: %v", err)
		} else {
			if u, err := d.Store.GetUserByEmail(ctx, email); err == nil && u != nil {
				remote.UserID = u.ID
				_ = d.Store.PutUserVault(ctx, remote)
			}
			return
		}
	}
	if d.vault.BaseURL() != "" {
		if err := d.vault.Unlock(ctx, email, password); err == nil {
			if err := d.pushUnlockedVault(ctx); err != nil {
				log.Printf("vault push after Vaultwarden sync: %v", err)
			}
			return
		}
		log.Printf("Vaultwarden unlock failed: check vault URL and password")
	}
}

func (d *DesktopApp) unlockVaultLocal(ctx context.Context, email, password string) bool {
	if d.vault == nil || password == "" {
		return false
	}
	u, err := d.Store.GetUserByEmail(ctx, email)
	if err != nil || u == nil {
		return false
	}
	snap, err := d.Store.GetUserVault(ctx, u.ID)
	if err != nil || snap == nil || snap.ProtectedKey == "" {
		return false
	}
	if err := d.vault.UnlockFromSnapshot(snap, password); err != nil {
		log.Printf("vault snapshot unlock: %v", err)
		return false
	}
	return true
}

// EnsureVaultUnlocked re-opens the in-memory vault from the local snapshot.
// Connect and search never wait on the connection server or Vaultwarden.
func (d *DesktopApp) EnsureVaultUnlocked(ctx context.Context) {
	if d.vault != nil && d.vault.Unlocked() {
		return
	}
	pw := d.sessionPasswordCopy()
	if pw == "" {
		return
	}
	email := ""
	if _, active, err := d.Sources.List(); err == nil && active != "" {
		if src, err := d.Sources.Get(active); err == nil {
			email = src.Email
		}
	}
	if email == "" {
		return
	}
	d.unlockVaultLocal(ctx, email, pw)
}

func (d *DesktopApp) pushUnlockedVault(ctx context.Context) error {
	if d.vault == nil || !d.vault.Unlocked() {
		return nil
	}
	snap, err := d.vault.ExportSnapshot()
	if err != nil {
		return err
	}
	if userID := d.currentUserID(ctx); userID != "" {
		snap.UserID = userID
		if err := d.Store.PutUserVault(ctx, snap); err != nil {
			return err
		}
	}
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return nil
	}
	return d.SyncEngine.PushVault(ctx, snap)
}

func (d *DesktopApp) setReachable(ok bool) {
	d.reachMu.Lock()
	d.reachAt = time.Now()
	d.reachOK = ok
	d.reachCached = true
	d.reachMu.Unlock()
}

// cachedServerDown is last sync/health result only — never probes the network.
// Search, connect, and page renders must not wait on the connection server.
func (d *DesktopApp) cachedServerDown() bool {
	d.reachMu.Lock()
	defer d.reachMu.Unlock()
	if !d.reachCached {
		return false
	}
	return !d.reachOK
}

func (d *DesktopApp) StartLoopback(ctx context.Context) (string, error) {
	d.loopCtx = ctx
	staticFS, _ := fs.Sub(web.Static, "static")
	application := app.New(d.Store, app.Config{
		Addr: ":0", Capabilities: d.Capabilities(), CapsFn: d.Capabilities, DeviceID: d.deviceID,
		Connect: d.ConnectItem, Disconnect: d.DisconnectVPN, Terminal: d.termHub,
		Datasources: &remotelyhttp.DatasourceAPI{
			List: d.ListDatasources, Save: d.SaveDatasource, Delete: d.DeleteDatasource,
			Connect: d.ConnectDatasource, Sync: d.SyncDatasource, OpenOffline: d.OpenOffline, Activate: d.ActivateDatasource,
		},
		VaultRemote: &remotelyhttp.VaultRemoteAPI{
			Pull: d.PullRemoteVault,
			Push: d.PushRemoteVault,
			OnUnlock: func(email, password string) {
				d.rememberSession(password)
			},
			EnsureUnlocked: d.EnsureVaultUnlocked,
		},
	}, staticFS)
	d.vault = application.Vault
	if _, active, err := d.Sources.List(); err == nil && active != "" {
		if src, err := d.Sources.Get(active); err == nil {
			d.bindVault(src)
		}
	}
	d.startSyncLoop()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	d.httpSrv = &http.Server{Handler: application.Router()}
	go func() {
		_ = d.httpSrv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = d.httpSrv.Shutdown(shutdown)
	}()
	return fmt.Sprintf("http://%s", ln.Addr().String()), nil
}

func (d *DesktopApp) ListDatasources() ([]models.Datasource, string, error) {
	items, active, err := d.Sources.List()
	if err != nil {
		return nil, "", err
	}
	out := make([]models.Datasource, 0, len(items))
	sessionOK := d.hasSessionPassword()
	for _, it := range items {
		out = append(out, models.Datasource{
			ID: it.ID, Name: it.Name, ServerURL: it.ServerURL, Email: it.Email,
			VaultURL: it.VaultURL, Active: it.ID == active, LastSync: it.LastSync,
			HasCatalog: fileExists(datasource.CatalogPath(it.ID)),
			Unlocked:   it.ID == active && sessionOK,
		})
	}
	return out, active, nil
}

func (d *DesktopApp) SaveDatasource(src models.Datasource) (models.Datasource, error) {
	got, err := d.Sources.Save(datasource.Source{ID: src.ID, Name: src.Name, ServerURL: src.ServerURL, Email: src.Email, VaultURL: src.VaultURL})
	if err != nil {
		return src, err
	}
	return models.Datasource{ID: got.ID, Name: got.Name, ServerURL: got.ServerURL, Email: got.Email, VaultURL: got.VaultURL}, nil
}

func (d *DesktopApp) DeleteDatasource(id string) error {
	return d.Sources.Delete(id)
}

func (d *DesktopApp) ConnectDatasource(ctx context.Context, id, password, totp string) error {
	src, err := d.Sources.Get(id)
	if err != nil {
		return fmt.Errorf("datasource not found")
	}
	st, err := sqlstore.Open(datasource.CatalogPath(id))
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = st.Close()
		}
	}()

	remote, loginErr := sync.Login(ctx, src.ServerURL, src.Email, password, totp)
	if loginErr != nil {
		if _, err := st.GetUserByEmail(ctx, src.Email); err != nil {
			return loginErr
		}
		log.Printf("server unreachable, opening cached catalog for %s", src.Name)
	} else {
		hash, err := auth.NewService(st).HashPassword(password)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		display := remote.User.DisplayName
		if display == "" {
			display = remote.User.Email
		}
		if err := st.UpsertUser(ctx, &models.User{
			ID: remote.User.ID, Email: remote.User.Email, DisplayName: display,
			PasswordHash: hash, IsAdmin: remote.User.IsAdmin, RowVersion: 1,
			UpdatedAt: now, CreatedAt: now,
		}); err != nil {
			return err
		}
		_ = d.Keychain.Save("ds-"+id+"-token", remote.Token)
		d.ServerURL = src.ServerURL
		d.Token = remote.Token
		d.SyncEngine = sync.New(src.ServerURL, remote.Token)
	}

	d.lastSync = nil // always full catalog pull after (re)login
	d.swap.Replace(st)
	keep = true
	d.Store = d.swap
	_ = d.Sources.SetActive(id)

	if remote != nil {
		if err := d.SyncNow(ctx); err != nil {
			return fmt.Errorf("signed in, but catalog sync failed: %w", err)
		}
		if d.lastSync != nil {
			_ = d.Sources.SetLastSync(id, *d.lastSync)
		}
	} else if src.LastSync != nil {
		d.lastSync = src.LastSync
	}
	d.bindVault(src)
	d.rememberSession(password)
	if loginErr != nil {
		d.unlockVaultLocal(ctx, src.Email, password)
	} else {
		d.autoUnlockVault(ctx, src.Email, password)
	}
	d.startSyncLoop()
	return nil
}

func (d *DesktopApp) ActivateDatasource(ctx context.Context, id string) error {
	src, err := d.Sources.Get(id)
	if err != nil {
		return fmt.Errorf("datasource not found")
	}
	if tok, err := d.Keychain.Load("ds-" + id + "-token"); err == nil && tok != "" {
		if err := d.SyncDatasource(ctx, id); err != nil {
			if offErr := d.OpenOffline(ctx, id); offErr != nil {
				return err
			}
		}
		d.bindVault(src)
		return nil
	}
	if err := d.OpenOffline(ctx, id); err != nil {
		return err
	}
	d.bindVault(src)
	return nil
}

func (d *DesktopApp) bindVault(src *datasource.Source) {
	if d.vault == nil || src == nil {
		return
	}
	u := src.VaultURL
	if u == "" {
		u = defaultVaultURL(src.ServerURL)
	}
	if u != "" {
		d.vault.SetBaseURL(u)
	}
}

func defaultVaultURL(serverURL string) string {
	return ""
}

// catalogNeedsFullPull is true when the local cache has no usable tree yet.
// Organizations alone are not enough: every /sync delta always returns orgs, so a
// stale lastSync would otherwise skip folders/items forever.
func (d *DesktopApp) catalogNeedsFullPull(ctx context.Context) bool {
	orgs, err := d.Store.ListOrganizations(ctx)
	if err != nil || len(orgs) == 0 {
		return true
	}
	folders, err := d.Store.ListFolders(ctx, orgs[0].ID)
	if err != nil || len(folders) == 0 {
		return true
	}
	return false
}

func (d *DesktopApp) SyncNow(ctx context.Context) error {
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return fmt.Errorf("not connected to a server")
	}
	if err := d.flushOutbox(ctx); err != nil {
		log.Printf("outbox push: %v", err)
	}
	since := time.Time{}
	if d.lastSync != nil && !d.catalogNeedsFullPull(ctx) {
		since = *d.lastSync
	} else if d.lastSync != nil {
		log.Printf("catalog sync: forcing full pull (local tree empty)")
	}
	delta, err := d.SyncEngine.PullSince(ctx, since)
	if err != nil {
		d.setReachable(false)
		return err
	}
	d.setReachable(true)
	if err := store.ApplySyncDelta(ctx, d.Store, delta); err != nil {
		return err
	}
	// Incremental returned nothing while cache still empty — one full retry.
	if !since.IsZero() && len(delta.Folders) == 0 && d.catalogNeedsFullPull(ctx) {
		log.Printf("catalog sync: incremental empty, retrying full pull")
		delta, err = d.SyncEngine.PullSince(ctx, time.Time{})
		if err != nil {
			return err
		}
		if err := store.ApplySyncDelta(ctx, d.Store, delta); err != nil {
			return err
		}
	}
	if orgs, err := d.Store.ListOrganizations(ctx); err == nil {
		nFolders, nItems := 0, 0
		if len(orgs) > 0 {
			if f, err := d.Store.ListFolders(ctx, orgs[0].ID); err == nil {
				nFolders = len(f)
			}
			if it, err := d.Store.ListItemsByOrg(ctx, orgs[0].ID); err == nil {
				nItems = len(it)
			}
		}
		log.Printf("catalog sync: %d orgs, %d folders, %d items (delta folders=%d items=%d)",
			len(orgs), nFolders, nItems, len(delta.Folders), len(delta.Items))
	}
	now := delta.ServerTime
	d.lastSync = &now
	_ = d.Cache.SetLastSync(now.Format(time.RFC3339))
	if _, active, err := d.Sources.List(); err == nil && active != "" {
		_ = d.Sources.SetLastSync(active, now)
	}
	for _, item := range delta.Items {
		b, _ := json.Marshal(item)
		_, _ = d.Cache.DB.Exec(`INSERT OR REPLACE INTO cached_items (id,payload,updated_at) VALUES (?,?,?)`,
			item.ID, string(b), item.UpdatedAt.Format(time.RFC3339))
	}
	if err := d.flushOutbox(ctx); err != nil {
		log.Printf("outbox push: %v", err)
	}
	if err := d.syncEncryptedVault(ctx); err != nil {
		log.Printf("vault snapshot sync: %v", err)
	}
	return nil
}

func (d *DesktopApp) flushOutbox(ctx context.Context) error {
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return nil
	}
	entries, err := d.Store.ListItemOutbox(ctx)
	if err != nil || len(entries) == 0 {
		return err
	}
	if err := d.SyncEngine.PushOutbox(ctx, entries); err != nil {
		return err
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ID)
	}
	return d.Store.ClearItemOutbox(ctx, ids)
}

func (d *DesktopApp) currentUserID(ctx context.Context) string {
	if _, active, err := d.Sources.List(); err == nil && active != "" {
		if src, err := d.Sources.Get(active); err == nil && src.Email != "" {
			if u, err := d.Store.GetUserByEmail(ctx, src.Email); err == nil {
				return u.ID
			}
		}
	}
	return ""
}

func (d *DesktopApp) syncEncryptedVault(ctx context.Context) error {
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return nil
	}
	remote, err := d.SyncEngine.PullVault(ctx)
	if err != nil {
		return err
	}
	userID := d.currentUserID(ctx)
	if remote != nil && remote.ProtectedKey != "" {
		if userID != "" {
			remote.UserID = userID
		}
		local, _ := d.Store.GetUserVault(ctx, remote.UserID)
		if local == nil || remote.UpdatedAt.After(local.UpdatedAt) || local.ProtectedKey == "" {
			if err := d.Store.PutUserVault(ctx, remote); err != nil {
				return err
			}
		}
		// Prefer server ciphertext for display — unlock if we have the session password.
		if d.vault != nil && !d.vault.Unlocked() {
			if pw := d.sessionPasswordCopy(); pw != "" {
				if err := d.vault.UnlockFromSnapshot(remote, pw); err != nil {
					log.Printf("vault unlock after sync: %v", err)
				}
			}
		} else if d.vault != nil && d.vault.Unlocked() && remote.ProtectedKey != "" {
			// Keep in-memory vault aligned with newer server copy when possible.
			if pw := d.sessionPasswordCopy(); pw != "" {
				_ = d.vault.UnlockFromSnapshot(remote, pw)
			}
		}
	}
	return nil
}

func (d *DesktopApp) PullRemoteVault(ctx context.Context) (*models.VaultSnapshot, error) {
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return nil, fmt.Errorf("not connected to a server")
	}
	return d.SyncEngine.PullVault(ctx)
}

func (d *DesktopApp) PushRemoteVault(ctx context.Context, snap *models.VaultSnapshot) error {
	if d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return fmt.Errorf("not connected to a server")
	}
	if userID := d.currentUserID(ctx); userID != "" && snap != nil {
		snap.UserID = userID
	}
	return d.SyncEngine.PushVault(ctx, snap)
}

func (d *DesktopApp) SyncDatasource(ctx context.Context, id string) error {
	src, err := d.Sources.Get(id)
	if err != nil {
		return fmt.Errorf("datasource not found")
	}
	tok, err := d.Keychain.Load("ds-" + id + "-token")
	if err != nil || tok == "" {
		return fmt.Errorf("connect once online to enable sync")
	}
	st, err := sqlstore.Open(datasource.CatalogPath(id))
	if err != nil {
		return err
	}
	d.swap.Replace(st)
	d.Store = d.swap
	_ = d.Sources.SetActive(id)
	d.SyncEngine = sync.New(src.ServerURL, tok)
	d.Token = tok
	d.ServerURL = src.ServerURL
	// Force full pull if cache has no tree (org-only cache + stale lastSync skips folders).
	if d.catalogNeedsFullPull(ctx) {
		d.lastSync = nil
	} else {
		d.lastSync = src.LastSync
	}
	if err := d.SyncNow(ctx); err != nil {
		return err
	}
	d.bindVault(src)
	if pw := d.sessionPasswordCopy(); pw != "" {
		d.autoUnlockVault(ctx, src.Email, pw)
	}
	d.startSyncLoop()
	return nil
}

func (d *DesktopApp) OpenOffline(ctx context.Context, id string) error {
	src, err := d.Sources.Get(id)
	if err != nil {
		return fmt.Errorf("datasource not found")
	}
	st, err := sqlstore.Open(datasource.CatalogPath(id))
	if err != nil {
		return err
	}
	if _, err := st.GetUserByEmail(ctx, src.Email); err != nil {
		_ = st.Close()
		return fmt.Errorf("no offline catalog — connect online once first")
	}
	d.swap.Replace(st)
	d.Store = d.swap
	_ = d.Sources.SetActive(id)
	d.lastSync = src.LastSync
	if tok, err := d.Keychain.Load("ds-" + id + "-token"); err == nil && tok != "" {
		d.SyncEngine = sync.New(src.ServerURL, tok)
		d.Token = tok
		d.ServerURL = src.ServerURL
		d.startSyncLoop()
	}
	d.bindVault(src)
	return nil
}

func (d *DesktopApp) restoreActiveCatalog() {
	_, active, err := d.Sources.List()
	if err != nil || active == "" {
		return
	}
	src, err := d.Sources.Get(active)
	if err != nil {
		return
	}
	st, err := sqlstore.Open(datasource.CatalogPath(active))
	if err != nil {
		return
	}
	d.swap.Replace(st)
	d.Store = d.swap
	d.lastSync = src.LastSync
	if tok, err := d.Keychain.Load("ds-" + active + "-token"); err == nil && tok != "" {
		d.SyncEngine = sync.New(src.ServerURL, tok)
		d.Token = tok
		d.ServerURL = src.ServerURL
	}
	d.bindVault(src)
}

func (d *DesktopApp) startSyncLoop() {
	if d.loopCtx == nil || d.SyncEngine == nil || d.SyncEngine.Token == "" {
		return
	}
	d.syncMu.Lock()
	if d.syncStop != nil {
		d.syncStop()
	}
	ctx, cancel := context.WithCancel(d.loopCtx)
	d.syncStop = cancel
	d.syncMu.Unlock()
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		if err := d.SyncNow(ctx); err != nil {
			log.Printf("auto-sync: %v", err)
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := d.SyncNow(ctx); err != nil {
					log.Printf("auto-sync: %v", err)
				}
			}
		}
	}()
}

func loadOrCreateDeviceID() string {
	dir, _ := os.UserConfigDir()
	path := filepath.Join(dir, "remotely", "device_id")
	if b, err := os.ReadFile(path); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	id := uuid.NewString()
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	_ = os.WriteFile(path, []byte(id), 0o600)
	return id
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func (d *DesktopApp) resolveVaultLogin(item *models.Item) (user, pass string, err error) {
	sec, err := d.resolveSecret(item)
	return sec.Username, sec.Password, err
}

func (d *DesktopApp) resolveSecret(item *models.Item) (vault.Secret, error) {
	catalog, _ := d.Store.ListItemsSince(context.Background(), time.Time{})
	return vault.ResolveSecret(d.vault, item.Settings, item.CredentialCipherID, item.Name, catalog)
}

func (d *DesktopApp) ConnectItem(ctx context.Context, itemID string) (string, error) {
	d.EnsureVaultUnlocked(ctx)
	item, err := d.Store.GetItem(ctx, itemID)
	if err != nil {
		return "", err
	}
	folders, err := d.Store.ListFolders(ctx, item.OrgID)
	if err != nil {
		return "", err
	}

	if item.Type == models.ItemTypeVPN {
		return "", d.bringUpVPN(ctx, item)
	}
	if item.Type == models.ItemTypeCredential || item.Type == models.ItemTypeSync {
		return "", fmt.Errorf("%s is not a session - open the linked vault entry instead", item.Type)
	}

	vpnStarted := false
	if vpnID := connect.EffectiveItemVPN(*item, folders); vpnID != nil {
		vpnItem, err := d.Store.GetItem(ctx, *vpnID)
		if err != nil {
			return "", fmt.Errorf("resolve VPN: %w", err)
		}
		if err := d.bringUpVPN(ctx, vpnItem); err != nil {
			return "", err
		}
		vpnStarted = true
	}

	var sessErr error
	sessionID := ""
	switch item.Type {
	case models.ItemTypeSSH:
		sessionID, sessErr = d.openEmbeddedSSH(ctx, item)
	case models.ItemTypeWeb:
		sessionID, sessErr = d.openEmbeddedWeb(item)
	default:
		var settings models.RDPSettings
		_ = json.Unmarshal(item.Settings, &settings)
		user, pass, rerr := d.resolveVaultLogin(item)
		if rerr != nil {
			log.Printf("credentials: %v", rerr)
		}
		if user == "" {
			user = settings.Username
		}
		if pass == "" {
			pass = settings.Password
		}
		prompt := connect.PromptFrom(ctx)
		user, pass = connect.MergeLogin(user, pass, prompt.Username, prompt.Password)
		if connect.PasswordLoginMissing(user, pass) {
			sessErr = &connect.NeedCredentialsError{ItemID: item.ID, Kind: "rdp", Host: settings.Host}
			break
		}
		if err := vpn.HealthCheck(settings.Host, settings.Port, 5*time.Second); err != nil {
			log.Printf("health check warning: %v", err)
		}
		sessErr = rdp.Connect(ctx, rdp.Credentials{Host: settings.Host, Port: settings.Port, Username: user, Password: pass})
	}
	if sessErr != nil && vpnStarted && connect.AsNeedCredentials(sessErr) == nil {
		_ = vpn.Disconnect(context.Background())
	}
	return sessionID, sessErr
}

func (d *DesktopApp) openEmbeddedSSH(ctx context.Context, item *models.Item) (string, error) {
	var settings models.SSHSettings
	_ = json.Unmarshal(item.Settings, &settings)
	sec, err := d.resolveSecret(item)
	if err != nil {
		log.Printf("credentials: %v", err)
		sec = vault.Secret{}
	}
	if sec.Username != "" {
		settings.Username = sec.Username
	}
	if settings.Host == "" {
		return "", fmt.Errorf("SSH host is empty")
	}
	if d.termHub == nil {
		return "", fmt.Errorf("embedded SSH is not available")
	}
	prompt := connect.PromptFrom(ctx)
	pass := sec.Password
	if pass == "" {
		pass = settings.Password
	}
	settings.Username, pass = connect.MergeLogin(settings.Username, pass, prompt.Username, prompt.Password)
	key := sec.PrivateKey
	if key == "" {
		key = settings.PrivateKey
	}
	if settings.Username == "" || (pass == "" && strings.TrimSpace(key) == "") {
		return "", &connect.NeedCredentialsError{ItemID: item.ID, Kind: "ssh", Host: settings.Host}
	}
	phrase := sec.Passphrase
	if phrase == "" {
		phrase = settings.Passphrase
	}
	info, err := d.termHub.OpenSSH(term.Credentials{
		Host: settings.Host, Port: settings.Port, Username: settings.Username, Password: pass,
		PrivateKey: key, Passphrase: phrase,
		Title: item.Name, ItemID: item.ID,
	})
	if err != nil {
		return "", err
	}
	return info.ID, nil
}

func (d *DesktopApp) openEmbeddedWeb(item *models.Item) (string, error) {
	var settings models.WebSettings
	_ = json.Unmarshal(item.Settings, &settings)
	if d.termHub == nil {
		return "", fmt.Errorf("embedded browser is not available")
	}
	info, err := d.termHub.OpenWeb(item.Name, item.ID, settings.URL)
	if err != nil {
		return "", err
	}
	return info.ID, nil
}

func (d *DesktopApp) DisconnectVPN(ctx context.Context) error {
	return vpn.Disconnect(ctx)
}

func (d *DesktopApp) bringUpVPN(ctx context.Context, item *models.Item) error {
	var vsettings models.VPNSettings
	_ = json.Unmarshal(item.Settings, &vsettings)
	cfgPath := vsettings.ConfigName
	if cfgPath == "" {
		cfgPath = item.Name
	}
	return vpn.Connect(ctx, vpn.Config{
		Provider:      vsettings.Provider,
		ConfigPath:    cfgPath,
		ConfigText:    vsettings.ConfigText,
		Name:          connect.CatalogVPNName(item.Name),
		PrivateKey:    vsettings.PrivateKey,
		PeerPublicKey: vsettings.PeerPublicKey,
		PresharedKey:  vsettings.PresharedKey,
		Addresses:     vsettings.Addresses,
		DNS:           vsettings.DNS,
		AllowedIPs:    vsettings.AllowedIPs,
		Endpoint:      vsettings.Endpoint,
		Keepalive:     vsettings.Keepalive,
	})
}

func OpenUI(raw string) error { return openHTTP(raw) }

func openHTTP(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid web url")
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", u.String()).Start()
	case "windows":
		return exec.Command("cmd", "/c", "start", "", u.String()).Start()
	default:
		return exec.Command("xdg-open", u.String()).Start()
	}
}

// RegisterDeepLink stub for remotely:// protocol handler.
func RegisterDeepLink() error {
	log.Println("remotely:// deep link registration stub — register in OS installer")
	return nil
}

func DefaultCachePath() string {
	dir, _ := os.UserConfigDir()
	return dir + "/remotely/cache.db"
}
