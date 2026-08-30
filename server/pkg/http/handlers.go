package http

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/audit"
	"github.com/rhw/remotely/server/pkg/auth"
	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/rdmimport"
	"github.com/rhw/remotely/server/pkg/store"
	"github.com/rhw/remotely/server/pkg/sync"
	"github.com/rhw/remotely/server/pkg/term"
	"github.com/rhw/remotely/server/pkg/vault"
	"github.com/rhw/remotely/server/web/templates"
)

type Handlers struct {
	store        store.Store
	auth         *auth.Service
	audit        *audit.Logger
	sync         *sync.Service
	vault        *vault.Client
	capabilities models.Capabilities
	capsFn       func() models.Capabilities
	deviceID     string
	connect      func(ctx context.Context, itemID string) (sessionID string, err error)
	disconnect   func(ctx context.Context) error
	datasources  *DatasourceAPI
	sessions     SessionAPI
	vaultRemote  *VaultRemoteAPI
}

// VaultRemoteAPI pulls/pushes the encrypted vault snapshot and ties desktop session unlock.
type VaultRemoteAPI struct {
	Pull           func(ctx context.Context) (*models.VaultSnapshot, error)
	Push           func(ctx context.Context, snap *models.VaultSnapshot) error
	OnUnlock       func(email, password string) // remember datasource password for the session
	EnsureUnlocked func(ctx context.Context)    // re-unlock from session password if needed
}

type SessionAPI struct {
	List  func() []term.Info
	Get   func(id string) (term.Info, bool)
	Close func(id string) error
	WS    func(w http.ResponseWriter, r *http.Request, id string)
}

func NewHandlers(st store.Store, authSvc *auth.Service, auditLog *audit.Logger, syncSvc *sync.Service, vaultClient *vault.Client, caps models.Capabilities, connectFn func(context.Context, string) (string, error), datasources *DatasourceAPI) *Handlers {
	return &Handlers{
		store: st, auth: authSvc, audit: auditLog, sync: syncSvc, vault: vaultClient, capabilities: caps, connect: connectFn, datasources: datasources,
	}
}

func (h *Handlers) SetLiveCaps(fn func() models.Capabilities) { h.capsFn = fn }
func (h *Handlers) SetDeviceID(id string)                     { h.deviceID = id }
func (h *Handlers) SetDisconnect(fn func(context.Context) error) {
	h.disconnect = fn
}
func (h *Handlers) SetSessions(api SessionAPI) { h.sessions = api }
func (h *Handlers) SetVaultRemote(api *VaultRemoteAPI) {
	h.vaultRemote = api
}

func (h *Handlers) caps() models.Capabilities {
	if h.capsFn != nil {
		return h.capsFn()
	}
	return h.capabilities
}

func (h *Handlers) enqueueItemUpsert(ctx context.Context, itemID string) {
	if h == nil || !h.caps().Offline {
		return
	}
	item, err := h.store.GetItem(ctx, itemID)
	if err != nil {
		return
	}
	_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: uuid.NewString(), ItemID: item.ID, Operation: "item.upsert",
		Payload: mustJSON(item), CreatedAt: time.Now().UTC(),
	})
}

func (h *Handlers) enqueueFolderUpsert(ctx context.Context, folderID string) {
	if h == nil || !h.caps().Offline {
		return
	}
	folder, err := h.store.GetFolder(ctx, folderID)
	if err != nil {
		return
	}
	_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
		ID: uuid.NewString(), ItemID: folder.ID, Operation: "folder.upsert",
		Payload: mustJSON(folder), CreatedAt: time.Now().UTC(),
	})
}

func (h *Handlers) device() string {
	if h.deviceID != "" {
		return h.deviceID
	}
	return "server"
}

func (h *Handlers) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token == "" {
			http.Redirect(w, r, h.loginPath(), http.StatusSeeOther)
			return
		}
		claims, err := h.auth.ParseToken(token)
		if err != nil {
			http.Redirect(w, r, h.loginPath(), http.StatusSeeOther)
			return
		}
		ctx := context.WithValue(r.Context(), claimsKey{}, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type claimsKey struct{}

func claimsFrom(ctx context.Context) *auth.Claims {
	c, _ := ctx.Value(claimsKey{}).(*auth.Claims)
	return c
}

func extractToken(r *http.Request) string {
	if c, err := r.Cookie("remotely_token"); err == nil {
		return c.Value
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimPrefix(auth, "Bearer ")
	}
	return ""
}

func (h *Handlers) LoginPage(w http.ResponseWriter, r *http.Request) {
	if h.caps().Desktop {
		http.Redirect(w, r, "/datasources", http.StatusSeeOther)
		return
	}
	templates.LoginPage().Render(r.Context(), w)
}

func (h *Handlers) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	email := r.FormValue("email")
	password := r.FormValue("password")
	totp := r.FormValue("totp")
	token, user, err := h.auth.Login(r.Context(), email, password, totp)
	if err == auth.ErrTOTPRequired {
		templates.LoginPageWithTOTP(email).Render(r.Context(), w)
		return
	}
	if err != nil {
		templates.LoginPageWithError("Invalid credentials").Render(r.Context(), w)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "remotely_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400})
	_ = h.audit.Log(r.Context(), user.ID, "login", "auth", "user login email="+user.Email, h.device())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handlers) Dashboard(w http.ResponseWriter, r *http.Request) {
	orgs, _ := h.store.ListOrganizations(r.Context())
	var orgID string
	if len(orgs) > 0 {
		orgID = orgs[0].ID
	}
	folders, _ := h.store.ListFolders(r.Context(), orgID)
	if dest := firstCatalogFolder(folders); dest != nil && r.URL.Query().Get("stay") == "" {
		http.Redirect(w, r, "/folders/"+dest.ID, http.StatusSeeOther)
		return
	}
	h.renderShell(r, "", "dashboard", templates.RenderToString(templates.DashboardContent(nil, r.URL.Query().Get("error"))), "", "").Render(r.Context(), w)
}

func (h *Handlers) ImportRDM(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	raw, err := readImportJSON(r)
	if err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	exp, err := rdmimport.Parse(raw)
	if err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	orgs, _ := h.store.ListOrganizations(r.Context())
	if len(orgs) == 0 {
		http.Redirect(w, r, "/settings?error="+urlQuery("no organization"), http.StatusSeeOther)
		return
	}
	plan := rdmimport.BuildPlan(orgs[0].ID, exp)
	claims := claimsFrom(r.Context())
	dest := "/"
	target := strings.TrimSpace(r.FormValue("vault"))
	if target == "private" {
		if claims == nil {
			http.Redirect(w, r, "/settings?error="+urlQuery("sign in required for a private import"), http.StatusSeeOther)
			return
		}
		root, err := h.ensurePrivateRoot(r.Context(), claims.UserID)
		if err != nil {
			http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		rdmimport.RekeyPlan(&plan)
		rdmimport.NestUnder(&plan, *root)
		rdmimport.StampOwner(&plan, claims.UserID)
		dest = "/vault"
	} else {
		existing, _ := h.store.ListFolders(r.Context(), orgs[0].ID)
		if root := rdmimport.FindConnectionsRoot(existing); root != nil {
			rdmimport.NestUnder(&plan, *root)
		}
	}
	res, err := rdmimport.Apply(r.Context(), h.store, orgs[0].ID, plan)
	if err != nil {
		http.Redirect(w, r, "/settings?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	h.enqueueImport(r.Context(), plan)
	if h.datasources != nil && h.datasources.Sync != nil {
		if _, active, err := h.datasources.List(); err == nil && active != "" {
			if err := h.datasources.Sync(r.Context(), active); err != nil {
				res.Stats.Warnings = append(res.Stats.Warnings, "server sync: "+err.Error())
			}
		}
	}
	actor := ""
	if claims != nil {
		actor = claims.UserID
	}
	_ = h.audit.Log(r.Context(), actor, "import.rdm", orgs[0].ID, fmt.Sprintf("vault=%s folders=%d items=%d", target, res.CreatedFolders+res.UpdatedFolders, res.CreatedItems+res.UpdatedItems), "")
	page := templates.ImportPage{
		CreatedFolders: res.CreatedFolders, UpdatedFolders: res.UpdatedFolders,
		CreatedItems: res.CreatedItems, UpdatedItems: res.UpdatedItems,
		Folders: res.Stats.Folders, RDP: res.Stats.RDP, SSH: res.Stats.SSH, Web: res.Stats.Web,
		VPN: res.Stats.VPN, Credentials: res.Stats.Credentials, Sync: res.Stats.Sync,
		Skipped: res.Stats.Skipped, Warnings: res.Stats.Warnings, Dest: dest,
	}
	if target == "private" {
		page.Vault = "Private"
	} else {
		page.Vault = "Shared"
	}
	nav := "catalog"
	if target == "private" {
		nav = "vault"
	}
	h.renderShell(r, "Import", nav, templates.RenderToString(templates.ImportResult(page)), "", "").Render(r.Context(), w)
}

func (h *Handlers) enqueueImport(ctx context.Context, plan rdmimport.Plan) {
	if !h.caps().Offline {
		return
	}
	inPlan := map[string]struct{}{}
	for i := range plan.Folders {
		inPlan[plan.Folders[i].ID] = struct{}{}
	}
	now := time.Now().UTC()
	seq := 0
	enqueue := func(op, itemID string, payload []byte) {
		seq++
		_ = h.store.EnqueueItemOutbox(ctx, &models.ItemOutboxEntry{
			ID: uuid.NewString(), ItemID: itemID, Operation: op, Payload: payload,
			CreatedAt: now.Add(time.Duration(seq) * time.Millisecond),
		})
	}
	addMissingFolder := func(id string) {
		if id == "" {
			return
		}
		if _, ok := inPlan[id]; ok {
			return
		}
		parent, err := h.store.GetFolder(ctx, id)
		if err != nil {
			return
		}
		enqueue("folder.upsert", parent.ID, mustJSON(parent))
		inPlan[parent.ID] = struct{}{}
	}
	for i := range plan.Folders {
		if plan.Folders[i].ParentID != nil {
			addMissingFolder(*plan.Folders[i].ParentID)
		}
	}
	for i := range plan.Items {
		addMissingFolder(plan.Items[i].FolderID)
	}
	for _, f := range store.OrderFolders(plan.Folders) {
		enqueue("folder.upsert", f.ID, mustJSON(f))
	}
	for i := range plan.Items {
		enqueue("item.upsert", plan.Items[i].ID, mustJSON(plan.Items[i]))
	}
}

func readImportJSON(r *http.Request) ([]byte, error) {
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "application/json") {
		return io.ReadAll(r.Body)
	}
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		if err := r.ParseForm(); err == nil {
			if s := r.FormValue("json"); s != "" {
				return []byte(s), nil
			}
		}
		return nil, fmt.Errorf("upload a Remote Desktop Manager JSON export")
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		if s := r.FormValue("json"); s != "" {
			return []byte(s), nil
		}
		return nil, fmt.Errorf("file required")
	}
	defer file.Close()
	return io.ReadAll(file)
}

func (h *Handlers) FolderView(w http.ResponseWriter, r *http.Request) {
	folderID := chi.URLParam(r, "folderID")
	folder, err := h.store.GetFolder(r.Context(), folderID)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if folderIsPrivate(folder) {
		http.Redirect(w, r, "/vault/folders/"+folderID, http.StatusSeeOther)
		return
	}
	claims := claimsFrom(r.Context())
	groupIDs, _ := h.store.ListUserGroupIDs(r.Context(), claims.UserID, folder.OrgID)
	if _, err := h.store.EffectiveRole(r.Context(), folderID, groupIDs); err != nil && !claims.IsAdmin {
		http.Error(w, "forbidden", 403)
		return
	}
	h.renderFolderPage(w, r, folder, "catalog", "")
}

func (h *Handlers) ItemView(w http.ResponseWriter, r *http.Request) {
	itemID := chi.URLParam(r, "itemID")
	item, err := h.store.GetItem(r.Context(), itemID)
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if itemIsPrivate(item) {
		http.Redirect(w, r, "/vault/items/"+itemID, http.StatusSeeOther)
		return
	}
	h.renderItemPage(w, r, item, "catalog", "")
}

func (h *Handlers) CreateFolder(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	now := time.Now().UTC()
	f := &models.Folder{
		ID:         uuid.NewString(),
		OrgID:      r.FormValue("org_id"),
		Name:       strings.TrimSpace(r.FormValue("name")),
		IconKind:   models.IconKindLucide,
		IconRef:    "folder",
		VPNMode:    connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit),
		RowVersion: 1,
		UpdatedAt:  now,
		CreatedAt:  now,
	}
	if f.Name == "" {
		http.Error(w, "name required", 400)
		return
	}
	if pid := r.FormValue("parent_id"); pid != "" {
		parent, err := h.store.GetFolder(r.Context(), pid)
		if err != nil {
			http.Error(w, "forbidden", 403)
			return
		}
		if folderIsPrivate(parent) {
			http.Error(w, "forbidden", 403)
			return
		}
		f.ParentID = &pid
	}
	if f.VPNMode == models.VPNModeSpecific {
		f.VPNItemID = connect.OptionalID(r.FormValue("vpn_item_id"))
	}
	claims := claimsFrom(r.Context())
	if err := h.store.CreateFolder(r.Context(), f); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if !h.bindFolderVPN(w, r, f) {
		return
	}
	if f.VPNMode == models.VPNModeSpecific {
		if err := h.store.UpdateFolder(r.Context(), f); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
	}
	h.enqueueFolderUpsert(r.Context(), f.ID)
	_ = h.audit.Log(r.Context(), claims.UserID, "folder.create", f.ID, f.Name, "")
	http.Redirect(w, r, "/folders/"+f.ID, http.StatusSeeOther)
}

func (h *Handlers) UpdateFolder(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	folder, err := h.store.GetFolder(r.Context(), chi.URLParam(r, "folderID"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if folderIsPrivate(folder) {
		http.Error(w, "forbidden", 403)
		return
	}
	if name := strings.TrimSpace(r.FormValue("name")); name != "" {
		folder.Name = name
	}
	folder.VPNMode = connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit)
	if !h.bindFolderVPN(w, r, folder) {
		return
	}
	if v := r.FormValue("row_version"); v != "" {
		folder.RowVersion, _ = strconv.ParseInt(v, 10, 64)
	}
	if err := h.store.UpdateFolder(r.Context(), folder); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	h.enqueueFolderUpsert(r.Context(), folder.ID)
	claims := claimsFrom(r.Context())
	_ = h.audit.Log(r.Context(), claims.UserID, "folder.update", folder.ID, folder.Name, "")
	http.Redirect(w, r, "/folders/"+folder.ID, http.StatusSeeOther)
}

func (h *Handlers) CreateItem(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	now := time.Now().UTC()
	item := itemFromForm(r)
	folder, err := h.store.GetFolder(r.Context(), item.FolderID)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return
	}
	if folderIsPrivate(folder) {
		http.Error(w, "forbidden", 403)
		return
	}
	item.ID = uuid.NewString()
	item.RowVersion = 1
	item.UpdatedAt = now
	item.CreatedAt = now
	claims := claimsFrom(r.Context())
	if err := h.store.CreateItem(r.Context(), item); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if !h.bindItemVPN(w, r, item) {
		return
	}
	if item.VPNMode == models.VPNModeSpecific {
		if err := h.store.UpdateItem(r.Context(), item); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
	}
	h.enqueueItemUpsert(r.Context(), item.ID)
	_ = h.audit.Log(r.Context(), claims.UserID, "item.create", item.ID, item.Name, "")
	http.Redirect(w, r, "/folders/"+item.FolderID, http.StatusSeeOther)
}

func (h *Handlers) UpdateItem(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	existing, err := h.store.GetItem(r.Context(), chi.URLParam(r, "itemID"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if itemIsPrivate(existing) {
		http.Error(w, "forbidden", 403)
		return
	}
	next := itemFromForm(r)
	next.ID = existing.ID
	next.OrgID = existing.OrgID
	next.FolderID = existing.FolderID
	next.CreatedAt = existing.CreatedAt
	if existing.Type == models.ItemTypeVPN && next.Type == models.ItemTypeVPN {
		next.Settings = mergeVPNSecrets(existing.Settings, next.Settings)
	}
	if next.Type == models.ItemTypeRDP || next.Type == models.ItemTypeSSH || next.Type == models.ItemTypeCredential {
		next.Settings = mergeItemSecrets(existing.Settings, next.Settings)
	}
	if !h.bindItemVPN(w, r, next) {
		return
	}
	if existing.Type == models.ItemTypeSync && string(next.Settings) == "{}" {
		next.Type = existing.Type
		next.Settings = existing.Settings
		next.VPNMode = existing.VPNMode
	}
	if v := r.FormValue("row_version"); v != "" {
		next.RowVersion, _ = strconv.ParseInt(v, 10, 64)
	} else {
		next.RowVersion = existing.RowVersion
	}
	if err := h.store.UpdateItem(r.Context(), next); err != nil {
		http.Error(w, err.Error(), 409)
		return
	}
	h.enqueueItemUpsert(r.Context(), next.ID)
	claims := claimsFrom(r.Context())
	_ = h.audit.Log(r.Context(), claims.UserID, "item.update", next.ID, next.Name, "")
	http.Redirect(w, r, "/items/"+next.ID, http.StatusSeeOther)
}

func (h *Handlers) ConnectItem(w http.ResponseWriter, r *http.Request) {
	itemID := chi.URLParam(r, "itemID")
	if h.connect == nil || !h.caps().Connect {
		http.Error(w, "connect is only available in the desktop app - open the Remotely desktop client", 403)
		return
	}
	item, _ := h.store.GetItem(r.Context(), itemID)
	_ = r.ParseForm()
	pass := r.FormValue("connect_password")
	if pass == "" {
		pass = r.FormValue("password")
	}
	ctx := connect.WithPrompt(r.Context(), connect.Prompt{
		Username: credFormValue(r, "connect_username", "username"),
		Password: pass,
	})
	sessionID, err := h.connect(ctx, itemID)
	if need := connect.AsNeedCredentials(err); need != nil {
		if need.ItemID == "" {
			need.ItemID = itemID
		}
		shown := *need
		shown.Username = ""
		if hxRequest(r) {
			writeHXTrigger(w, map[string]interface{}{"needCredentials": shown})
			return
		}
		http.Redirect(w, r, "/items/"+itemID+"?prompt=1", http.StatusSeeOther)
		return
	}
	if err != nil {
		if hxRequest(r) {
			// 2xx so HTMX applies HX-Trigger (it ignores triggers on 4xx).
			writeHXTrigger(w, map[string]interface{}{"sessionError": err.Error()})
			return
		}
		http.Redirect(w, r, "/items/"+itemID+"?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	claims := claimsFrom(r.Context())
	target := itemID
	details := "connected"
	if item != nil {
		target = item.ID
		details = itemConnectDetails(item, claims.Email)
	}
	_ = h.audit.Log(r.Context(), claims.UserID, "item.connect", target, details, h.device())
	if sessionID != "" {
		title := itemID
		host := ""
		if item != nil {
			title = item.Name
			host = itemHost(item)
		}
		payload := map[string]string{"id": sessionID, "title": title, "host": host, "kind": "ssh"}
		if item != nil && item.Type == models.ItemTypeWeb {
			payload["kind"] = "web"
			if u, err := term.ParseWebURL(host); err == nil {
				payload["url"] = u.String()
				payload["host"] = u.Host
			}
		} else if info, ok := h.sessionInfo(sessionID); ok {
			payload["kind"] = info.Kind
			if info.URL != "" {
				payload["url"] = info.URL
			}
		}
		triggers := map[string]interface{}{"sessionOpen": payload}
		if payload["kind"] == "ssh" {
			triggers["sshSession"] = payload
		}
		if hxRequest(r) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("HX-Trigger", string(mustJSON(triggers)))
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		next := "/items/" + itemID + "?session=" + url.QueryEscape(sessionID) + "&title=" + url.QueryEscape(title) + "&kind=" + url.QueryEscape(payload["kind"])
		if payload["url"] != "" {
			next += "&url=" + url.QueryEscape(payload["url"])
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	if hxRequest(r) {
		writeHXTrigger(w, map[string]interface{}{"connectDone": true})
		return
	}
	http.Redirect(w, r, "/items/"+itemID, http.StatusSeeOther)
}

func (h *Handlers) sessionInfo(id string) (term.Info, bool) {
	if h.sessions.Get == nil {
		return term.Info{}, false
	}
	return h.sessions.Get(id)
}

func hxRequest(r *http.Request) bool {
	return r.Header.Get("HX-Request") == "true"
}

func writeHXTrigger(w http.ResponseWriter, triggers map[string]interface{}) {
	w.Header().Set("HX-Trigger", string(mustJSON(triggers)))
	w.WriteHeader(http.StatusNoContent)
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (h *Handlers) DisconnectVPN(w http.ResponseWriter, r *http.Request) {
	if h.disconnect == nil || !h.caps().Connect {
		http.Error(w, "disconnect is only available in the desktop app", 403)
		return
	}
	name := h.caps().ActiveVPN
	_ = r.ParseForm()
	dest := localRedirect(r, "/")
	if err := h.disconnect(r.Context()); err != nil {
		http.Redirect(w, r, dest+"?error="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	claims := claimsFrom(r.Context())
	_ = h.audit.Log(r.Context(), claims.UserID, "vpn.disconnect", name, "tunnel down", h.device())
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func localRedirect(r *http.Request, fallback string) string {
	if p := strings.TrimSpace(r.FormValue("return")); isLocalPath(p) {
		return p
	}
	return localPathFromReferer(r.Header.Get("Referer"), fallback)
}

func localPathFromReferer(ref, fallback string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return fallback
	}
	if i := strings.Index(ref, "://"); i >= 0 {
		rest := ref[i+3:]
		slash := strings.Index(rest, "/")
		if slash < 0 {
			return fallback
		}
		ref = rest[slash:]
	}
	if q := strings.IndexAny(ref, "?#"); q >= 0 {
		ref = ref[:q]
	}
	if !isLocalPath(ref) {
		return fallback
	}
	return ref
}

func isLocalPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

func itemConnectDetails(item *models.Item, actorEmail string) string {
	host := itemHost(item)
	return fmt.Sprintf("id=%s type=%s host=%s actor=%s", item.ID, item.Type, host, actorEmail)
}

func itemHost(item *models.Item) string {
	if item == nil {
		return ""
	}
	var raw map[string]interface{}
	_ = json.Unmarshal(item.Settings, &raw)
	if raw == nil {
		return ""
	}
	if h, ok := raw["host"].(string); ok && h != "" {
		return h
	}
	if u, ok := raw["url"].(string); ok {
		return u
	}
	return ""
}

func itemFromForm(r *http.Request) *models.Item {
	typ := models.ItemType(r.FormValue("type"))
	if typ != models.ItemTypeRDP && typ != models.ItemTypeSSH && typ != models.ItemTypeVPN && typ != models.ItemTypeWeb && typ != models.ItemTypeCredential && typ != models.ItemTypeSync {
		typ = models.ItemTypeRDP
	}
	port := 0
	if p := r.FormValue("port"); p != "" {
		port, _ = strconv.Atoi(p)
	}
	settings := map[string]interface{}{}
	var credCipher *string
	switch typ {
	case models.ItemTypeVPN:
		s := vpnSettingsFromForm(r, nil)
		b, _ := json.Marshal(s)
		_ = json.Unmarshal(b, &settings)
	case models.ItemTypeWeb:
		settings["url"] = r.FormValue("url")
		if settings["url"] == "" {
			settings["url"] = r.FormValue("host")
		}
	case models.ItemTypeCredential:
		applyCredentialEntryForm(r, settings)
	case models.ItemTypeSync:
		settings["vault_url"] = strings.TrimSpace(r.FormValue("vault_url"))
		settings["email"] = strings.TrimSpace(r.FormValue("email"))
		if n := strings.TrimSpace(r.FormValue("notes")); n != "" {
			settings["notes"] = n
		}
	default:
		if port == 0 {
			if typ == models.ItemTypeSSH {
				port = 22
			} else {
				port = 3389
			}
		}
		settings["host"] = r.FormValue("host")
		settings["port"] = port
		credCipher = applyCredentialForm(r, settings)
	}
	if typ != models.ItemTypeRDP && typ != models.ItemTypeSSH {
		if vs := strings.TrimSpace(r.FormValue("vault_search")); vs != "" {
			settings["vault_search"] = vs
		}
	}
	settingsJSON, _ := json.Marshal(settings)
	item := &models.Item{
		OrgID:    r.FormValue("org_id"),
		FolderID: r.FormValue("folder_id"),
		Name:     strings.TrimSpace(r.FormValue("name")),
		Type:     typ,
		Settings: settingsJSON,
		VPNMode:  connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit),
	}
	if typ == models.ItemTypeRDP || typ == models.ItemTypeSSH {
		item.CredentialCipherID = credCipher
	} else if cid := strings.TrimSpace(r.FormValue("credential_cipher_id")); cid != "" {
		item.CredentialCipherID = &cid
	}
	if typ == models.ItemTypeCredential || typ == models.ItemTypeSync {
		item.VPNMode = models.VPNModeNone
		item.VPNItemID = nil
	}
	if item.VPNMode == models.VPNModeSpecific {
		item.VPNItemID = connect.OptionalID(r.FormValue("vpn_item_id"))
	}
	return item
}

func applyCredentialEntryForm(r *http.Request, settings map[string]interface{}) {
	user := credFormValue(r, "cred_username", "username")
	pub := credFormValue(r, "cred_public_key", "public_key")
	kind := strings.ToLower(strings.TrimSpace(r.FormValue("cred_kind")))
	privateKey := credFormValue(r, "cred_private_key", "private_key")
	if kind != models.CredKindSSHKey && kind != models.CredKindPassword {
		if pub != "" || privateKey != "" {
			kind = models.CredKindSSHKey
		} else {
			kind = models.CredKindPassword
		}
	}
	settings["kind"] = kind
	settings["username"] = user
	settings["public_key"] = pub
	if p := credFormValue(r, "cred_password", "password"); p != "" {
		settings["password"] = p
	}
	if strings.TrimSpace(privateKey) != "" {
		settings["private_key"] = privateKey
	}
	if p := credFormValue(r, "cred_passphrase", "passphrase"); p != "" {
		settings["passphrase"] = p
	}
	if vs := strings.TrimSpace(r.FormValue("vault_search")); vs != "" {
		settings["vault_search"] = vs
	}
}

// credFormValue prefers uniquely named credential fields so a sibling SSH/RDP
// input with the same fallback name cannot steal an empty first value.
func credFormValue(r *http.Request, preferred, fallback string) string {
	_ = r.ParseForm()
	if r.PostForm != nil {
		if _, ok := r.PostForm[preferred]; ok {
			return strings.TrimSpace(r.PostForm.Get(preferred))
		}
	}
	if r.Form != nil {
		if _, ok := r.Form[preferred]; ok {
			return strings.TrimSpace(r.Form.Get(preferred))
		}
	}
	return strings.TrimSpace(r.FormValue(fallback))
}

func applyCredentialForm(r *http.Request, settings map[string]interface{}) *string {
	mode := strings.ToLower(strings.TrimSpace(r.FormValue("credential_mode")))
	cid := strings.TrimSpace(r.FormValue("credential_cipher_id"))
	vs := strings.TrimSpace(r.FormValue("vault_search"))
	user := strings.TrimSpace(r.FormValue("username"))
	if mode != vault.CredModeLinked && mode != vault.CredModeStatic && mode != vault.CredModeSearch {
		var ptr *string
		if cid != "" {
			ptr = &cid
		}
		probe, _ := json.Marshal(map[string]string{"username": user, "vault_search": vs})
		mode = vault.InferCredentialMode(probe, ptr)
	}
	settings["credential_mode"] = mode
	switch mode {
	case vault.CredModeStatic:
		settings["username"] = user
		if p := r.FormValue("password"); p != "" {
			settings["password"] = p
		}
		if k := strings.TrimSpace(r.FormValue("private_key")); k != "" {
			settings["private_key"] = k
		}
		if p := r.FormValue("passphrase"); p != "" {
			settings["passphrase"] = p
		}
		return nil
	case vault.CredModeLinked:
		if vs != "" {
			settings["vault_search"] = vs
		}
		if cid == "" {
			return nil
		}
		return &cid
	default:
		if vs != "" {
			settings["vault_search"] = vs
		}
		return nil
	}
}

func folderPage(folder *models.Folder, folders []models.Folder, items, orgItems []models.Item, caps models.Capabilities, routePrefix string) templates.FolderPage {
	private := routePrefix == "/vault"
	vpnItems := vpnOnly(orgItems)
	eff := connect.VPNItemByID(connect.EffectiveFolderVPN(folder.ID, folders), orgItems)
	rows := make([]templates.ItemRow, 0, len(items))
	for _, it := range items {
		if it.Type == models.ItemTypeVPN {
			continue
		}
		row := templates.ItemRow{Item: it, VPNLabel: vpnModeLabel(it.VPNMode, connect.VPNItemByID(connect.EffectiveItemVPN(it, folders), orgItems))}
		var host struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		_ = json.Unmarshal(it.Settings, &host)
		row.Host = host.Host
		row.Port = host.Port
		if row.Host == "" {
			var web models.WebSettings
			_ = json.Unmarshal(it.Settings, &web)
			row.Host = web.URL
		}
		if row.Host == "" && it.Type == models.ItemTypeCredential {
			var cs models.CredentialSettings
			_ = json.Unmarshal(it.Settings, &cs)
			switch {
			case vault.SecretFromSettings(it.Settings).Empty():
				row.Host = "no secrets"
			case cs.Username != "":
				row.Host = cs.Username
			case cs.Kind == models.CredKindSSHKey || cs.PublicKey != "" || cs.PrivateKey != "":
				row.Host = "SSH key"
			default:
				row.Host = "Username / password"
			}
		}
		if row.Host == "" && it.Type == models.ItemTypeSync {
			var sync struct {
				VaultURL string `json:"vault_url"`
				Email    string `json:"email"`
			}
			_ = json.Unmarshal(it.Settings, &sync)
			if sync.VaultURL != "" {
				row.Host = sync.VaultURL
			} else if sync.Email != "" {
				row.Host = sync.Email
			} else {
				row.Host = "Bitwarden Sync"
			}
		}
		rows = append(rows, row)
	}
	var children []models.Folder
	for _, f := range folders {
		if f.ParentID != nil && *f.ParentID == folder.ID {
			children = append(children, f)
		}
	}
	childCards := make([]templates.FolderChildCard, 0, len(children))
	for _, ch := range children {
		card := templates.FolderChildCard{ID: ch.ID, Name: ch.Name, IconRef: ch.IconRef}
		if card.IconRef == "" {
			card.IconRef = "folder"
		}
		for _, f := range folders {
			if f.ParentID != nil && *f.ParentID == ch.ID {
				card.SubfolderCount++
			}
		}
		for _, it := range orgItems {
			if it.FolderID == ch.ID && it.Type != models.ItemTypeVPN {
				card.ItemCount++
			}
		}
		childCards = append(childCards, card)
	}
	return templates.FolderPage{
		Folder: folder, Nav: folderNav(folders, folder.ID), Items: rows, Children: children,
		ChildCards: childCards, VPNItems: vpnItems, Caps: caps, EffectiveVPN: itemName(eff),
		VPN:         vpnEditorFromItem(connect.VPNItemByID(folder.VPNItemID, orgItems)),
		RoutePrefix: routePrefix, Private: private,
		ShowImport:  !private && (folder.ParentID == nil || *folder.ParentID == ""),
		ShowTitle:   !isCatalogRootFolder(folder),
		FolderCount: len(children), ItemCount: len(rows),
	}
}

func itemPage(item *models.Item, folders []models.Folder, orgItems []models.Item, caps models.Capabilities, routePrefix string) templates.ItemPage {
	display := *item
	if display.Type == models.ItemTypeVPN {
		display.Name = connect.CatalogVPNName(display.Name)
	}
	eff := connect.VPNItemByID(connect.EffectiveItemVPN(*item, folders), orgItems)
	page := templates.ItemPage{
		Item: &display, Caps: caps, DeepLink: fmt.Sprintf("remotely://item/%s", item.ID),
		VPNItems: vpnOnly(orgItems), EffectiveVPN: itemName(eff),
		VPNLabel: vpnModeLabel(item.VPNMode, eff), RoutePrefix: routePrefix,
	}
	if item.Type == models.ItemTypeVPN {
		page.VPN = vpnEditorFromItem(item)
	} else {
		page.VPN = vpnEditorFromItem(connect.VPNItemByID(item.VPNItemID, orgItems))
	}
	var raw map[string]interface{}
	_ = json.Unmarshal(item.Settings, &raw)
	if raw != nil {
		if h, ok := raw["host"].(string); ok {
			page.Host = h
		}
		switch p := raw["port"].(type) {
		case float64:
			page.Port = int(p)
		}
		if u, ok := raw["username"].(string); ok {
			page.Username = u
		}
		if p, ok := raw["provider"].(string); ok {
			page.Provider = p
		}
		if c, ok := raw["config_name"].(string); ok {
			page.ConfigName = c
		}
		if ep, ok := raw["endpoint"].(string); ok && page.VPN.Endpoint == "" {
			page.VPN.Endpoint = ep
		}
		if u, ok := raw["url"].(string); ok {
			page.URL = u
		}
		if vs, ok := raw["vault_search"].(string); ok {
			page.VaultSearch = vs
		}
		if u, ok := raw["vault_url"].(string); ok {
			page.VaultURL = u
		}
		if e, ok := raw["email"].(string); ok {
			page.SyncEmail = e
		}
		if n, ok := raw["notes"].(string); ok {
			page.Notes = n
		}
		if p, ok := raw["password"].(string); ok && strings.TrimSpace(p) != "" {
			page.HasPassword = true
		}
		if k, ok := raw["kind"].(string); ok {
			page.CredKind = k
		}
		if pk, ok := raw["public_key"].(string); ok {
			page.PublicKey = strings.TrimSpace(pk)
			page.PublicKeyShort = shortKey(page.PublicKey)
		}
		if pk, ok := raw["private_key"].(string); ok && strings.TrimSpace(pk) != "" {
			page.HasPrivateKey = true
		}
		if pp, ok := raw["passphrase"].(string); ok && strings.TrimSpace(pp) != "" {
			page.HasPassphrase = true
		}
	}
	if page.CredKind == "" && (page.PublicKey != "" || page.HasPrivateKey) {
		page.CredKind = models.CredKindSSHKey
	}
	if page.CredKind == "" {
		page.CredKind = models.CredKindPassword
	}
	page.CredMode = vault.InferCredentialMode(item.Settings, item.CredentialCipherID)
	return page
}

func folderNav(folders []models.Folder, activeID string) []templates.FolderNav {
	byParent := map[string][]models.Folder{}
	var roots []models.Folder
	for _, f := range folders {
		if f.ParentID == nil || *f.ParentID == "" {
			roots = append(roots, f)
			continue
		}
		byParent[*f.ParentID] = append(byParent[*f.ParentID], f)
	}
	var out []templates.FolderNav
	var walk func(models.Folder, int)
	walk = func(f models.Folder, depth int) {
		out = append(out, templates.FolderNav{ID: f.ID, Name: f.Name, IconRef: f.IconRef, Depth: depth, Active: f.ID == activeID})
		for _, child := range byParent[f.ID] {
			walk(child, depth+1)
		}
	}
	for _, root := range roots {
		walk(root, 0)
	}
	return out
}

func vpnOnly(items []models.Item) []models.Item {
	var out []models.Item
	for _, it := range items {
		if it.Type == models.ItemTypeVPN {
			it.Name = connect.CatalogVPNName(it.Name)
			out = append(out, it)
		}
	}
	return out
}

func itemName(it *models.Item) string {
	if it == nil {
		return ""
	}
	if it.Type == models.ItemTypeVPN {
		return connect.CatalogVPNName(it.Name)
	}
	return it.Name
}

func vpnModeLabel(mode models.VPNMode, effective *models.Item) string {
	name := itemName(effective)
	switch mode {
	case models.VPNModeNone:
		return "None"
	case models.VPNModeSpecific:
		if name != "" {
			return "Specific · " + name
		}
		return "Specific"
	default:
		if name != "" {
			return "Inherited · " + name
		}
		return "Inherited (parent folder)"
	}
}

func (h *Handlers) AuditView(w http.ResponseWriter, r *http.Request) {
	events, _ := h.store.ListAudit(r.Context(), 100, 0)
	rows := h.auditRowsFromEvents(r.Context(), events)
	h.renderShell(r, "Audit Log", "audit", templates.RenderToString(templates.AuditContent(rows)), "", "").Render(r.Context(), w)
}

func (h *Handlers) auditRowsForItem(ctx context.Context, item *models.Item) []templates.AuditRow {
	if item == nil {
		return nil
	}
	events, err := h.store.ListAudit(ctx, 500, 0)
	if err != nil {
		return nil
	}
	var matched []models.AuditEvent
	for _, e := range events {
		if e.Target == item.ID || e.Target == item.Name || strings.Contains(e.Details, "id="+item.ID) {
			matched = append(matched, e)
			if len(matched) >= 40 {
				break
			}
		}
	}
	return h.auditRowsFromEvents(ctx, matched)
}

func (h *Handlers) auditRowsFromEvents(ctx context.Context, events []models.AuditEvent) []templates.AuditRow {
	rows := make([]templates.AuditRow, 0, len(events))
	emails := map[string]string{}
	for _, e := range events {
		actor := e.ActorID
		if cached, ok := emails[e.ActorID]; ok {
			actor = cached
		} else if u, err := h.store.GetUserByID(ctx, e.ActorID); err == nil {
			actor = u.Email
			emails[e.ActorID] = u.Email
		}
		rows = append(rows, templates.AuditRow{
			Time: e.Timestamp.Format("2006-01-02 15:04:05"), Actor: actor,
			Action: e.Action, Target: e.Target, Details: e.Details, Device: e.DeviceID, Hash: e.Hash,
		})
	}
	return rows
}

func (h *Handlers) AuditExportCSV(w http.ResponseWriter, r *http.Request) {
	events, _ := h.store.ListAudit(r.Context(), 10000, 0)
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=audit.csv")
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "actor_id", "action", "target", "details", "device_id", "prev_hash", "hash", "timestamp"})
	for _, e := range events {
		_ = cw.Write([]string{e.ID, e.ActorID, e.Action, e.Target, e.Details, e.DeviceID, e.PrevHash, e.Hash, e.Timestamp.Format(time.RFC3339)})
	}
	cw.Flush()
}

func (h *Handlers) AuditExportJSON(w http.ResponseWriter, r *http.Request) {
	events, _ := h.store.ListAudit(r.Context(), 10000, 0)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(events)
}

func (h *Handlers) CommandPaletteSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	orgs, _ := h.store.ListOrganizations(r.Context())
	var results []templates.SearchResult
	private := catalogSearchIsPrivate(r)
	if len(orgs) > 0 {
		var folders []models.Folder
		folderBase, itemBase := "/folders/", "/items/"
		if private {
			if claims := claimsFrom(r.Context()); claims != nil {
				folders, _ = h.store.ListPrivateFolders(r.Context(), orgs[0].ID, claims.UserID)
			}
			folderBase, itemBase = "/vault/folders/", "/vault/items/"
		} else {
			folders, _ = h.store.ListFolders(r.Context(), orgs[0].ID)
		}
		folders = foldersInScope(folders, private)
		for _, f := range folders {
			if q == "" || strings.Contains(strings.ToLower(f.Name), strings.ToLower(q)) {
				results = append(results, templates.SearchResult{Label: f.Name, Href: folderBase + f.ID, Kind: "folder"})
			}
		}
		for _, folder := range folders {
			items, _ := h.store.ListItems(r.Context(), folder.ID)
			items = itemsInScope(items, private)
			for _, it := range items {
				if q == "" || strings.Contains(strings.ToLower(it.Name), strings.ToLower(q)) {
					results = append(results, templates.SearchResult{Label: it.Name, Href: itemBase + it.ID, Kind: string(it.Type)})
				}
			}
		}
	}
	if h.caps().VaultUnlock && h.vault != nil && h.vault.Unlocked() && q != "" {
		hits := h.vault.SearchShared(q)
		href := "/vault/shared"
		if private {
			hits = h.vault.SearchPersonal(q)
			href = "/vault/logins"
		}
		for _, hit := range hits {
			results = append(results, templates.SearchResult{Label: hit.Name + " · " + hit.Username, Href: href, Kind: "vault"})
		}
	}
	if len(results) > 40 {
		results = results[:40]
	}
	templates.CommandPaletteResults(results).Render(r.Context(), w)
}

func catalogSearchIsPrivate(r *http.Request) bool {
	ref := r.Header.Get("Referer")
	if ref == "" {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil {
		return false
	}
	path := u.Path
	if strings.HasPrefix(path, "/vault/shared") {
		return false
	}
	return strings.HasPrefix(path, "/vault")
}

func (h *Handlers) SyncDelta(w http.ResponseWriter, r *http.Request) {
	sinceStr := r.URL.Query().Get("since")
	var since time.Time
	if sinceStr != "" {
		var err error
		since, err = time.Parse(time.RFC3339Nano, sinceStr)
		if err != nil {
			since, _ = time.Parse(time.RFC3339, sinceStr)
		}
	}
	if claims := claimsFrom(r.Context()); claims != nil {
		_, _ = h.ensurePrivateRoot(r.Context(), claims.UserID)
	}
	delta, err := h.sync.Delta(r.Context(), since)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if claims := claimsFrom(r.Context()); claims != nil {
		delta.Folders = filterCatalogForUser(delta.Folders, claims.UserID)
		delta.Items = filterCatalogItemsForUser(delta.Items, claims.UserID)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(delta)
}

func filterCatalogForUser(folders []models.Folder, userID string) []models.Folder {
	out := make([]models.Folder, 0, len(folders))
	for _, f := range folders {
		if f.OwnerUserID == nil || *f.OwnerUserID == "" || *f.OwnerUserID == userID {
			out = append(out, f)
		}
	}
	return out
}

func filterCatalogItemsForUser(items []models.Item, userID string) []models.Item {
	out := make([]models.Item, 0, len(items))
	for _, it := range items {
		if it.OwnerUserID == nil || *it.OwnerUserID == "" || *it.OwnerUserID == userID {
			out = append(out, it)
		}
	}
	return out
}

func (h *Handlers) SyncPush(w http.ResponseWriter, r *http.Request) {
	var entries []models.ItemOutboxEntry
	if err := json.NewDecoder(r.Body).Decode(&entries); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := h.sync.PushOutbox(r.Context(), entries); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if claims := claimsFrom(r.Context()); claims != nil {
		_, _ = h.ensurePrivateRoot(r.Context(), claims.UserID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) SyncVaultGet(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	snap, err := h.store.GetUserVault(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if snap == nil {
		http.Error(w, "no encrypted vault", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snap)
}

func (h *Handlers) SyncVaultPut(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r.Context())
	if claims == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var snap models.VaultSnapshot
	if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if snap.ProtectedKey == "" || len(snap.Ciphers) == 0 {
		http.Error(w, "encrypted vault snapshot required", http.StatusBadRequest)
		return
	}
	snap.UserID = claims.UserID
	if snap.Email == "" {
		snap.Email = claims.Email
	}
	if err := h.store.PutUserVault(r.Context(), &snap); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) TOTPSetup(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r.Context())
	secret, uri, err := h.auth.SetupTOTP(r.Context(), claims.UserID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	templates.TOTPSetupPage(secret, uri).Render(r.Context(), w)
}

func (h *Handlers) TOTPEnable(w http.ResponseWriter, r *http.Request) {
	claims := claimsFrom(r.Context())
	code := r.FormValue("code")
	if err := h.auth.EnableTOTP(r.Context(), claims.UserID, code); err != nil {
		http.Error(w, "invalid code", 400)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handlers) VaultSearch(w http.ResponseWriter, r *http.Request) {
	if !h.caps().VaultUnlock {
		http.Error(w, "vault unlock only on desktop", 403)
		return
	}
	if h.vaultRemote != nil && h.vaultRemote.EnsureUnlocked != nil {
		h.vaultRemote.EnsureUnlocked(r.Context())
	}
	q := r.URL.Query().Get("q")
	if q == "" {
		q = r.URL.Query().Get("vault_search")
	}
	unlocked := h.vault != nil && h.vault.Unlocked()
	var hits []vault.Hit
	if unlocked {
		hits = h.vault.SearchAll(q)
	}
	catalog, _ := h.store.ListItemsSince(r.Context(), time.Time{})
	hits = append(hits, vault.CatalogCredentialHits(catalog, q)...)
	templates.VaultSearchResults(hits, unlocked).Render(r.Context(), w)
}

func (h *Handlers) VaultPage(w http.ResponseWriter, r *http.Request) {
	h.PrivateVaultRoot(w, r)
}

func (h *Handlers) VaultLoginsPage(w http.ResponseWriter, r *http.Request) {
	h.vaultView(w, r, false)
}

func (h *Handlers) VaultSharedPage(w http.ResponseWriter, r *http.Request) {
	h.vaultView(w, r, true)
}

func (h *Handlers) vaultView(w http.ResponseWriter, r *http.Request, shared bool) {
	if !h.caps().VaultUnlock {
		http.Error(w, "vault unlock is only available in the desktop app", 403)
		return
	}
	if h.vaultRemote != nil && h.vaultRemote.EnsureUnlocked != nil {
		h.vaultRemote.EnsureUnlocked(r.Context())
	}
	claims := claimsFrom(r.Context())
	unlocked := h.vault != nil && h.vault.Unlocked()
	var hits []vault.Hit
	if unlocked {
		q := r.URL.Query().Get("q")
		if shared {
			hits = h.vault.SearchShared(q)
		} else {
			hits = h.vault.SearchPersonal(q)
		}
	}
	vaultURL := h.activeVaultURL()
	email := claims.Email
	if h.vault != nil {
		if h.vault.BaseURL() != "" {
			vaultURL = h.vault.BaseURL()
		}
		if h.vault.Email() != "" {
			email = h.vault.Email()
		}
	}
	title := "Private vault"
	nav := "vault"
	if shared {
		title = "Shared vault"
		nav = "vault-shared"
	}
	var hasSnapshot bool
	var snapshotAt string
	if claims != nil {
		if snap, err := h.store.GetUserVault(r.Context(), claims.UserID); err == nil && snap != nil && snap.ProtectedKey != "" {
			hasSnapshot = true
			if !snap.UpdatedAt.IsZero() {
				snapshotAt = snap.UpdatedAt.UTC().Format(time.RFC3339)
			}
		}
	}
	h.renderShell(r, title, nav, templates.RenderToString(templates.VaultPage(templates.VaultPageData{
		Unlocked: unlocked, SessionUnlocked: h.caps().SessionUnlocked, Shared: shared, URL: vaultURL, Email: email, Hits: hits,
		Error: r.URL.Query().Get("error"), Notice: r.URL.Query().Get("ok"),
		HasSnapshot: hasSnapshot, SnapshotAt: snapshotAt,
	})), "", "").Render(r.Context(), w)
}

func (h *Handlers) VaultBitwardenSync(w http.ResponseWriter, r *http.Request) {
	if !h.caps().VaultUnlock {
		http.Error(w, "vault sync is desktop-only", 403)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	rawURL := strings.TrimSpace(r.FormValue("url"))
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	returnTo := strings.TrimSpace(r.FormValue("return"))
	if returnTo == "" {
		returnTo = "/vault"
	}
	if rawURL == "" || email == "" || password == "" {
		http.Redirect(w, r, returnTo+"?error="+urlQuery("Vaultwarden URL, email and password are required"), http.StatusSeeOther)
		return
	}
	h.vault.SetBaseURL(rawURL)
	h.persistVaultURL(rawURL)
	if err := h.vault.Unlock(r.Context(), email, password); err != nil {
		http.Redirect(w, r, returnTo+"?error="+urlQuery("Vaultwarden sync failed: "+err.Error()), http.StatusSeeOther)
		return
	}
	claims := claimsFrom(r.Context())
	if err := h.persistUnlockedVault(r.Context(), claims); err != nil {
		http.Redirect(w, r, returnTo+"?error="+urlQuery("synced locally but server push failed: "+err.Error()), http.StatusSeeOther)
		return
	}
	if h.vaultRemote != nil && h.vaultRemote.OnUnlock != nil {
		h.vaultRemote.OnUnlock(email, password)
	}
	if claims != nil {
		target := email
		if itemID := strings.TrimSpace(r.FormValue("item_id")); itemID != "" {
			target = itemID
		}
		_ = h.audit.Log(r.Context(), claims.UserID, "vault.bitwarden_sync", target, "pulled encrypted vault from Vaultwarden", h.device())
	}
	http.Redirect(w, r, returnTo+"?ok="+urlQuery("Bitwarden Sync complete - personal and shared logins updated"), http.StatusSeeOther)
}

func (h *Handlers) ItemBitwardenSync(w http.ResponseWriter, r *http.Request) {
	itemID := chi.URLParam(r, "itemID")
	item, err := h.store.GetItem(r.Context(), itemID)
	if err != nil || item.Type != models.ItemTypeSync {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	var settings map[string]interface{}
	_ = json.Unmarshal(item.Settings, &settings)
	urlVal, _ := settings["vault_url"].(string)
	email, _ := settings["email"].(string)
	if v := strings.TrimSpace(r.FormValue("url")); v != "" {
		urlVal = v
	}
	if v := strings.TrimSpace(r.FormValue("email")); v != "" {
		email = v
	}
	r.Form.Set("url", urlVal)
	r.Form.Set("email", email)
	r.Form.Set("return", "/items/"+itemID)
	r.Form.Set("item_id", itemID)
	h.VaultBitwardenSync(w, r)
}

func (h *Handlers) activeVaultURL() string {
	if h.datasources == nil {
		if h.vault != nil {
			return h.vault.BaseURL()
		}
		return ""
	}
	items, active, err := h.datasources.List()
	if err != nil {
		return ""
	}
	for _, it := range items {
		if it.ID == active {
			if it.VaultURL != "" {
				return it.VaultURL
			}
			return defaultVaultURL(it.ServerURL)
		}
	}
	return ""
}

func defaultVaultURL(serverURL string) string {
	// Only use an explicitly configured Vaultwarden URL — do not invent host:8081.
	return ""
}

func (h *Handlers) VaultUnlock(w http.ResponseWriter, r *http.Request) {
	if !h.caps().VaultUnlock {
		http.Error(w, "personal vault is desktop-only", 403)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	dest := "/vault"
	if r.FormValue("shared") == "1" {
		dest = "/vault/shared"
	}
	if raw := strings.TrimSpace(r.FormValue("url")); raw != "" {
		h.vault.SetBaseURL(raw)
		h.persistVaultURL(raw)
	}
	email := strings.TrimSpace(r.FormValue("email"))
	password := r.FormValue("password")
	claims := claimsFrom(r.Context())
	if email == "" && claims != nil {
		email = claims.Email
	}
	if password == "" {
		http.Redirect(w, r, dest+"?error="+urlQuery("password required"), http.StatusSeeOther)
		return
	}

	// 1) Encrypted snapshot from connection server / local catalog.
	// 2) Optional live Vaultwarden if URL configured — then push ciphertext to the connection server.
	snapErr := h.unlockFromEncryptedSnapshot(r.Context(), claims, password)
	fromVaultwarden := false
	if snapErr == nil {
		// ok
	} else if liveErr := h.unlockFromVaultwarden(r.Context(), email, password); liveErr == nil {
		fromVaultwarden = true
	} else {
		msg := snapErr.Error()
		if h.vault.BaseURL() != "" {
			msg = fmt.Sprintf("%v; Vaultwarden: %v", snapErr, liveErr)
		} else if errors.Is(snapErr, errNoVaultSnapshot) {
			msg = "no encrypted vault on the connection server yet - set a Vaultwarden URL on the datasource and sync once online"
		}
		http.Redirect(w, r, dest+"?error="+urlQuery(msg), http.StatusSeeOther)
		return
	}
	scope := "private"
	if dest == "/vault/shared" {
		scope = "public"
	}
	if fromVaultwarden {
		_ = h.persistUnlockedVault(r.Context(), claims)
	}
	if h.vaultRemote != nil && h.vaultRemote.OnUnlock != nil {
		h.vaultRemote.OnUnlock(email, password)
	}
	if claims != nil {
		_ = h.audit.Log(r.Context(), claims.UserID, "vault.unlock", scope, "encrypted vault unlocked on desktop", h.device())
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

var errNoVaultSnapshot = errors.New("no encrypted vault copy yet")

func (h *Handlers) unlockFromVaultwarden(ctx context.Context, email, password string) error {
	if h.vault == nil || h.vault.BaseURL() == "" {
		return fmt.Errorf("no Vaultwarden URL configured")
	}
	return h.vault.Unlock(ctx, email, password)
}

func (h *Handlers) unlockFromEncryptedSnapshot(ctx context.Context, claims *auth.Claims, password string) error {
	if h.vault == nil {
		return fmt.Errorf("vault client missing")
	}
	var snap *models.VaultSnapshot
	if claims != nil {
		snap, _ = h.store.GetUserVault(ctx, claims.UserID)
	}
	if (snap == nil || snap.ProtectedKey == "") && h.vaultRemote != nil && h.vaultRemote.Pull != nil {
		remote, err := h.vaultRemote.Pull(ctx)
		if err == nil && remote != nil && remote.ProtectedKey != "" {
			snap = remote
			if claims != nil {
				snap.UserID = claims.UserID
				_ = h.store.PutUserVault(ctx, snap)
			}
		}
	}
	if snap == nil || snap.ProtectedKey == "" {
		return errNoVaultSnapshot
	}
	return h.vault.UnlockFromSnapshot(snap, password)
}

func (h *Handlers) persistUnlockedVault(ctx context.Context, claims *auth.Claims) error {
	if h.vault == nil || !h.vault.Unlocked() {
		return nil
	}
	snap, err := h.vault.ExportSnapshot()
	if err != nil {
		return err
	}
	if claims != nil {
		snap.UserID = claims.UserID
		if snap.Email == "" {
			snap.Email = claims.Email
		}
	}
	if snap.UserID != "" {
		if err := h.store.PutUserVault(ctx, snap); err != nil {
			return err
		}
	}
	if h.vaultRemote != nil && h.vaultRemote.Push != nil {
		return h.vaultRemote.Push(ctx, snap)
	}
	return nil
}

func (h *Handlers) persistVaultURL(raw string) {
	if h.datasources == nil {
		return
	}
	items, active, err := h.datasources.List()
	if err != nil || active == "" {
		return
	}
	for _, it := range items {
		if it.ID == active {
			it.VaultURL = raw
			_, _ = h.datasources.Save(it)
			return
		}
	}
}

func mustJSON(v interface{}) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func shortKey(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= 48 {
		return s
	}
	return s[:40] + "…"
}

func mergeItemSecrets(oldSettings, nextSettings json.RawMessage) json.RawMessage {
	var oldM, nextM map[string]interface{}
	_ = json.Unmarshal(oldSettings, &oldM)
	_ = json.Unmarshal(nextSettings, &nextM)
	if nextM == nil {
		nextM = map[string]interface{}{}
	}
	if _, ok := nextM["password"]; !ok && oldM != nil {
		if v, ok := oldM["password"]; ok {
			nextM["password"] = v
		}
	}
	for _, k := range []string{"private_key", "passphrase"} {
		if _, ok := nextM[k]; ok {
			continue
		}
		if oldM != nil {
			if v, ok := oldM[k]; ok {
				nextM[k] = v
			}
		}
	}
	b, _ := json.Marshal(nextM)
	return b
}

func mergeVPNSecrets(oldSettings, nextSettings json.RawMessage) json.RawMessage {
	var oldM, nextM map[string]interface{}
	_ = json.Unmarshal(oldSettings, &oldM)
	_ = json.Unmarshal(nextSettings, &nextM)
	if nextM == nil {
		nextM = map[string]interface{}{}
	}
	for _, k := range []string{"private_key", "peer_public_key", "preshared_key", "endpoint", "addresses", "dns", "allowed_ips", "keepalive", "config_text", "config_name", "provider"} {
		if _, ok := nextM[k]; ok {
			continue
		}
		if oldM != nil {
			if v, ok := oldM[k]; ok {
				nextM[k] = v
			}
		}
	}
	b, _ := json.Marshal(nextM)
	return b
}

func fmtError(w http.ResponseWriter, msg string, code int) {
	http.Error(w, msg, code)
}

var _ = fmt.Sprintf
