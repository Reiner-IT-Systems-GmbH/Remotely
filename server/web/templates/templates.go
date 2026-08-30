package templates

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/vault"
)

type Component interface {
	Render(ctx context.Context, w io.Writer) error
}

type stringComponent string

func (s stringComponent) Render(_ context.Context, w io.Writer) error {
	_, err := io.WriteString(w, string(s))
	return err
}

func (s stringComponent) String() string { return string(s) }

type CatalogNode struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Href     string        `json:"href"`
	Kind     string        `json:"kind"`
	Icon     string        `json:"icon"`
	Depth    int           `json:"depth"`
	Active   bool          `json:"active"`
	Children []CatalogNode `json:"children,omitempty"`
}

type ShellData struct {
	Title            string
	UserEmail        string
	Capabilities     models.Capabilities
	ActiveNav        string
	Content          string
	Datasources      []models.Datasource
	ActiveDatasource string
	Tree             []CatalogNode
	TreeJSON         string
	CatalogPrivate   bool
	CatalogOrgID     string
	CatalogRootID    string
	CreatePrefix     string
	CreateParentID   string
	ActiveFolder     string
	ActiveItem       string
}

func Shell(data ShellData) Component {
	offlineBanner := ""
	// Only when the connection server is unreachable — not merely because the desktop supports offline.
	if data.Capabilities.ServerDown {
		synced := "never"
		if data.Capabilities.LastSyncedAt != nil {
			synced = data.Capabilities.LastSyncedAt.UTC().Format(time.RFC3339)
		}
		offlineBanner = fmt.Sprintf(`<div class="bg-amber-900/40 border-b border-amber-700 text-amber-200 px-4 py-2 text-sm">Offline mode — connection server unreachable · last synced: %s</div>`, template.HTMLEscapeString(synced))
	}
	connectNote := ""
	if !data.Capabilities.Connect {
		connectNote = `<p class="text-xs text-zinc-500 mt-2">VPN, RDP, SSH and Web start on your computer via the Remotely desktop app. Opening the server in a browser cannot bring up a tunnel.</p>`
	}
	treeJSON := data.TreeJSON
	if treeJSON == "" {
		treeJSON = "[]"
	}
	return renderTpl("shell", map[string]interface{}{
		"Title": data.Title, "UserEmail": data.UserEmail, "ActiveNav": data.ActiveNav,
		"Content": template.HTML(data.Content), "OfflineBanner": template.HTML(offlineBanner),
		"ConnectNote": template.HTML(connectNote), "VaultUnlock": data.Capabilities.VaultUnlock,
		"VaultUnlocked":    data.Capabilities.VaultUnlocked,
		"SessionUnlocked":  data.Capabilities.SessionUnlocked,
		"Desktop":          data.Capabilities.Desktop,
		"Connect":          data.Capabilities.Connect,
		"ActiveVPN":        data.Capabilities.ActiveVPN,
		"Datasources":      data.Datasources,
		"ActiveDatasource": data.ActiveDatasource,
		"Tree":             data.Tree,
		"CatalogPrivate":   data.CatalogPrivate,
		"CatalogOrgID":     data.CatalogOrgID,
		"CreatePrefix":     data.CreatePrefix,
		"CreateParentID":   data.CreateParentID,
		"CanCreate":        data.CreateParentID != "" && data.CatalogOrgID != "",
		// template.JS keeps JSON as a raw JS/JSON literal inside <script>; template.HTML
		// still gets string-escaped in script context and breaks Alpine parsing.
		"TreeJSON": template.JS(treeJSON),
	})
}

func LoginPage() Component {
	return renderTpl("login", map[string]interface{}{"Error": "", "TOTP": false, "Email": ""})
}

func LoginPageWithError(msg string) Component {
	return renderTpl("login", map[string]interface{}{"Error": msg, "TOTP": false, "Email": ""})
}

func LoginPageWithTOTP(email string) Component {
	return renderTpl("login", map[string]interface{}{"Error": "", "TOTP": true, "Email": email})
}

type DatasourcesData struct {
	Items        []models.Datasource
	Error        string
	Notice       string
	AutoUnlockID string // first active+locked row opens unlock expand on load
	Embedded     bool
}

type SettingsPage struct {
	UserEmail   string
	Desktop     bool
	Host        string
	Error       string
	Notice      string
	Datasources DatasourcesData
}

func SettingsContent(page SettingsPage) Component {
	return renderTpl("settings", page)
}

func DatasourcesPage(data DatasourcesData) Component {
	return renderTpl("datasources", data)
}

func DatasourcesBody(data DatasourcesData) Component {
	return renderTpl("datasources_body", data)
}

func DashboardContent(folders []models.Folder, errMsg string) Component {
	return renderTpl("dashboard", map[string]interface{}{"Folders": folders, "Error": errMsg})
}

type ImportPage struct {
	CreatedFolders int
	UpdatedFolders int
	CreatedItems   int
	UpdatedItems   int
	Folders        int
	RDP            int
	SSH            int
	Web            int
	VPN            int
	Credentials    int
	Sync           int
	Skipped        int
	Warnings       []string
	Vault          string
	Dest           string
}

func ImportResult(page ImportPage) Component {
	return renderTpl("import_result", page)
}

type FolderNav struct {
	ID      string
	Name    string
	IconRef string
	Depth   int
	Active  bool
}

type ItemRow struct {
	Item     models.Item
	VPNLabel string
	Host     string
	Port     int
}

type FolderChildCard struct {
	ID             string
	Name           string
	IconRef        string
	SubfolderCount int
	ItemCount      int
}

type VPNEditor struct {
	Provider      string
	ConfigName    string
	ConfigText    string
	Endpoint      string
	Addresses     string
	HasPrivateKey bool
}

type FolderPage struct {
	Folder       *models.Folder
	Nav          []FolderNav
	Children     []models.Folder
	ChildCards   []FolderChildCard
	Items        []ItemRow
	VPNItems     []models.Item
	Caps         models.Capabilities
	EffectiveVPN string
	VPN          VPNEditor
	RoutePrefix  string
	Private      bool
	ShowImport   bool
	ShowTitle    bool
	FolderCount  int
	ItemCount    int
	Edit         bool
	Error        string
	Notice       string
}

type ItemPage struct {
	Item           *models.Item
	Caps           models.Capabilities
	DeepLink       string
	RoutePrefix    string
	VPNItems       []models.Item
	EffectiveVPN   string
	VPNLabel       string
	VPN            VPNEditor
	Host           string
	Port           int
	Username       string
	URL            string
	Provider       string
	ConfigName     string
	VaultSearch    string
	VaultURL       string
	SyncEmail      string
	Notes          string
	CredMode       string
	CredKind       string
	CredSource     string
	HasPassword    bool
	HasPrivateKey  bool
	HasPassphrase  bool
	PublicKey      string
	PublicKeyShort string
	Error          string
	Notice         string
	Edit           bool
	PromptOpen     bool
	PromptUser     string
	Audit          []AuditRow
}

func FolderContent(page FolderPage) Component {
	return renderTpl("folder", page)
}

func ItemDetail(page ItemPage) Component {
	return renderTpl("item", page)
}

func AuditContent(rows []AuditRow) Component {
	return renderTpl("audit", map[string]interface{}{"Events": rows})
}

type AuditRow struct {
	Time, Actor, Action, Target, Details, Device, Hash string
}

type SearchResult struct {
	Label string
	Href  string
	Kind  string
}

func CommandPaletteResults(results []SearchResult) Component {
	return renderTpl("palette", map[string]interface{}{"Results": results})
}

func TOTPSetupPage(secret, uri string) Component {
	return renderTpl("totp", map[string]interface{}{"Secret": secret, "URI": uri})
}

func VaultSearchResults(hits []vault.Hit, unlocked bool) Component {
	return renderTpl("vault_search", map[string]interface{}{"Hits": hits, "Unlocked": unlocked})
}

type VaultPageData struct {
	Unlocked        bool
	SessionUnlocked bool
	Shared          bool
	URL             string
	Email           string
	Hits            []vault.Hit
	Error           string
	Notice          string
	HasSnapshot     bool
	SnapshotAt      string
}

func VaultPage(data VaultPageData) Component {
	return renderTpl("vault_page", data)
}

var baseTemplates = template.Must(template.New("base").Funcs(template.FuncMap{
	"icon": func(name string) template.HTML {
		return template.HTML(lucideSVG(name, "w-4 h-4 shrink-0"))
	},
	"iconLg": func(name string) template.HTML {
		return template.HTML(lucideSVG(name, "w-5 h-5 shrink-0"))
	},
	"indent": func(depth int) string {
		if depth <= 0 {
			return "0"
		}
		return fmt.Sprintf("%drem", depth)
	},
	"eqType": func(t models.ItemType, want string) bool { return string(t) == want },
	"eqMode": func(m models.VPNMode, want string) bool { return string(m) == want },
	"vpnBadge": func(name string) string {
		n := connect.CatalogVPNName(name)
		if n == "" || strings.EqualFold(n, "vpn") {
			return "VPN"
		}
		return "VPN " + n
	},
	"typeIcon": func(t models.ItemType) string {
		switch t {
		case models.ItemTypeRDP:
			return "monitor"
		case models.ItemTypeSSH:
			return "terminal"
		case models.ItemTypeWeb:
			return "globe"
		case models.ItemTypeVPN:
			return "shield"
		case models.ItemTypeCredential:
			return "key-round"
		case models.ItemTypeSync:
			return "refresh-cw"
		default:
			return "file"
		}
	},
	"deref": func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	},
}).Parse(`{{define "shell"}}<!DOCTYPE html>
<html lang="en" class="dark">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
  <title>{{if .Title}}{{.Title}} · {{end}}Remotely</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://unpkg.com/htmx.org@2.0.4"></script>
  <script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.min.css"/>
  <script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.min.js"></script>
  <link rel="stylesheet" href="/static/app.css"/>
  <style>[x-cloak]{display:none !important}</style>
</head>
<body class="bg-zinc-950 text-zinc-100 h-screen overflow-hidden" data-nav="{{.ActiveNav}}" data-catalog="{{if .CatalogPrivate}}private{{else}}shared{{end}}" data-connect="{{if .Connect}}1{{end}}" x-data="{ paletteOpen: false, createOpen: false, createKind: '', credKind: 'password' }" @keydown.window.ctrl.k.prevent="paletteOpen = true" @open-create.window="createOpen = true; createKind = ''; credKind = 'password'" @keydown.window.escape="$store.catalog && $store.catalog.onEscape()" @keydown.window.delete="$store.catalog && $store.catalog.onDeleteKey($event)" @keydown.window.backspace="$store.catalog && $store.catalog.onDeleteKey($event)">
{{.OfflineBanner}}
{{template "busy_script"}}
<script type="application/json" id="catalog-tree-data">{{.TreeJSON}}</script>
<div class="flex h-full min-h-0">
  <aside class="sidebar w-[17.5rem] bg-zinc-900/95 border-r border-zinc-800/80 flex flex-col h-full min-h-0 shrink-0"
    x-data="catalogSidebar(parseCatalogTree())">
    <div class="px-3 pt-3 pb-3 border-b border-zinc-800/80 space-y-2.5 shrink-0">
      <div class="flex items-center justify-between gap-2">
        <span class="text-emerald-400 font-semibold text-sm tracking-tight">Remotely</span>
        <button type="button" @click="paletteOpen=true" class="p-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80" title="Command palette (Ctrl+K)">{{icon "search"}}</button>
      </div>
      {{if and .Desktop (not .SessionUnlocked)}}
      <a href="/settings#datasource" class="block text-[11px] px-2 py-1.5 rounded-md bg-amber-950/50 border border-amber-800/60 text-amber-200 hover:bg-amber-900/40">Datasource locked — unlock in Settings</a>
      {{end}}
      <div class="relative">
        <span class="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500">{{icon "search"}}</span>
        <input type="search" x-model="q" placeholder="Filter folders &amp; connections…"
          class="w-full text-sm pl-8 pr-2.5 py-1.5 bg-zinc-950/80 border border-zinc-700/80 rounded-lg placeholder:text-zinc-600 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"/>
      </div>
    </div>
    <div class="flex items-center justify-between px-2 pt-1.5 pb-0.5 shrink-0">
      <button type="button" class="text-[11px] text-zinc-500 hover:text-zinc-200 px-1"
        @click="$store.catalog.toggleAllVisible()"
        x-text="$store.catalog.allVisibleSelected() ? 'Deselect all' : 'Select all'"></button>
      {{if .CanCreate}}
      <button type="button" @click="$dispatch('open-create')" class="inline-flex items-center justify-center w-7 h-7 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white shadow-sm" title="Add folder or connection">{{icon "plus"}}</button>
      {{end}}
    </div>
    <div class="flex-1 overflow-y-auto min-h-0 py-1 text-sm sidebar-scroll">
      <p class="px-3 py-2 text-xs text-zinc-500" x-show="flat.length === 0">
        {{if .CatalogPrivate}}No private entries yet.{{else}}{{if .Desktop}}No shared entries yet.{{else}}No connections yet — import a connection export or create folders.{{end}}{{end}}
      </p>
      <template x-for="row in flat" :key="row.id + '-' + row.depth">
        <div class="px-1">
          <div class="flex items-center gap-0.5 rounded-md group"
            :class="(row.active || ($store.catalog && $store.catalog.hasRow(row))) ? 'bg-emerald-500/15 text-emerald-300' : 'text-zinc-300 hover:bg-zinc-800/70'"
            :style="'padding-left:' + (0.35 + row.depth * 0.7) + 'rem'"
            :data-sel="$store.catalog.rowKey(row)"
            @contextmenu.prevent="$store.catalog.openMenu($event, row)">
            <button type="button" class="shrink-0 w-4 h-4 flex items-center justify-center rounded border text-[10px] leading-none"
              :class="($store.catalog && $store.catalog.hasRow(row)) ? 'border-emerald-500 bg-emerald-600 text-white opacity-100' : 'border-zinc-600 text-transparent opacity-0 group-hover:opacity-100'"
              @click.stop="$store.catalog.toggleKey($store.catalog.rowKey(row))" title="Select">✓</button>
            <button type="button" class="shrink-0 w-5 h-5 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-200"
              x-show="row.kind === 'folder'" @click.stop="toggle(row.id)" :aria-label="isOpen(row.id) ? 'Collapse' : 'Expand'">
              <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="w-3.5 h-3.5 transition-transform" :class="isOpen(row.id) ? 'rotate-90' : ''"><path d="m9 18 6-6-6-6"/></svg>
            </button>
            <span class="shrink-0 w-5 h-5" x-show="row.kind !== 'folder'"></span>
            <a :href="row.href" class="flex items-center gap-2 min-w-0 flex-1 py-1 pr-2 truncate select-none"
              @click="onRowClick($event, row)" @dblclick="onRowClick($event, row)">
              <span class="shrink-0 opacity-80" x-html="iconSvg(row.icon)"></span>
              <span class="truncate" x-text="row.name"></span>
            </a>
          </div>
        </div>
      </template>
    </div>
    <div class="shrink-0 sticky bottom-0 border-t border-zinc-800/80 bg-zinc-900/95 p-2 flex items-center justify-around z-10 backdrop-blur">
      <a href="/" class="nav-catalog-shared flex flex-col items-center gap-0.5 px-3 py-1.5 rounded-lg text-zinc-400 hover:bg-zinc-800/80" title="Shared catalog">
        {{iconLg "users"}}<span class="text-[10px]">Shared</span>
      </a>
      <a href="/vault" class="nav-catalog-private flex flex-col items-center gap-0.5 px-3 py-1.5 rounded-lg text-zinc-400 hover:bg-zinc-800/80" title="Private catalog">
        {{if .VaultUnlocked}}{{iconLg "unlock"}}{{else}}{{iconLg "lock"}}{{end}}<span class="text-[10px]">Private</span>
      </a>
    </div>
  </aside>
  <main class="flex-1 flex flex-col min-w-0 min-h-0 bg-gradient-to-br from-zinc-950 via-zinc-950 to-zinc-900">
    <header class="h-12 shrink-0 border-b border-zinc-800/80 flex items-center justify-between px-5 bg-zinc-950/40 backdrop-blur">
      <div class="flex items-center gap-3 min-w-0">
        <button type="button" class="text-[11px] text-zinc-500 hover:text-zinc-200 shrink-0"
          @click="$store.catalog.toggleAllVisible()"
          x-text="$store.catalog && $store.catalog.allVisibleSelected() ? 'Deselect all' : 'Select all'"></button>
        <h1 class="text-sm font-medium tracking-wide text-zinc-100 truncate">{{if .Title}}{{.Title}}{{end}}</h1>
      </div>
      <div class="flex items-center gap-3">
        <template x-if="$store.catalog && $store.catalog.count() > 0">
          <div class="flex items-center gap-2 mr-2">
            <span class="text-xs text-emerald-300" x-text="$store.catalog.count() + ' selected'"></span>
            <button type="button" class="text-xs px-2 py-1 rounded-md bg-zinc-800 hover:bg-zinc-700 border border-zinc-600" x-show="$store.catalog.count() === 1" @click="$store.catalog.editSelected()">Edit</button>
            <button type="button" class="text-xs px-2 py-1 rounded-md bg-red-950/80 hover:bg-red-900/80 border border-red-800 text-red-200" @click="$store.catalog.deleteSelected()">Delete</button>
            <button type="button" class="text-xs text-zinc-500 hover:text-zinc-300" @click="$store.catalog.clear()">Clear</button>
          </div>
        </template>
        {{if .ActiveVPN}}
        <form method="POST" action="/vpn/disconnect" class="flex items-center gap-2">
          <span class="text-xs text-amber-300">{{vpnBadge .ActiveVPN}}</span>
          <button class="text-xs px-2 py-1 bg-zinc-800 hover:bg-zinc-700 rounded-md border border-zinc-600">Disconnect VPN</button>
        </form>
        {{end}}
        <span class="text-xs text-zinc-500 truncate max-w-[12rem]">{{.UserEmail}}</span>
        <a href="/settings" class="nav-settings p-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80" title="Tools & settings">{{icon "settings"}}</a>
      </div>
    </header>
    <div id="connect-error" class="hidden mx-5 mt-3 px-3 py-2 text-sm text-red-300 bg-red-950/60 border border-red-900 rounded-lg whitespace-pre-wrap" role="alert"></div>
    <div id="page-content" class="flex-1 p-6 overflow-auto min-h-0">{{.Content}}{{.ConnectNote}}</div>
    {{if .Desktop}}
    <div id="session-dock" class="hidden flex-1 flex flex-col min-h-0 bg-black">
      <div id="session-tabs" class="flex items-center gap-1 px-2 py-1 bg-zinc-900 border-y border-zinc-800 overflow-x-auto text-sm"></div>
      <div id="session-error" class="hidden px-3 py-2 text-sm text-red-300 bg-red-950/60 border-b border-red-900"></div>
      <div id="session-terms" class="flex-1 relative min-h-0"></div>
    </div>
    {{end}}
  </main>
</div>
{{template "busy_overlay"}}
{{template "connect_cred_modal"}}
<div x-show="createOpen" x-cloak class="fixed inset-0 bg-black/60 flex items-start justify-center pt-20 z-50" @click.self="createOpen=false; createKind=''" @keydown.escape.window="createOpen=false; createKind=''">
  <div class="bg-zinc-900 border border-zinc-700 rounded-xl w-full max-w-md shadow-xl mx-4">
    <div class="flex items-center justify-between px-4 py-3 border-b border-zinc-800">
      <h2 class="text-sm font-medium">{{if .CatalogPrivate}}Add to Private{{else}}Add to Shared{{end}}</h2>
      <button type="button" class="text-xs text-zinc-500 hover:text-zinc-200" @click="createOpen=false; createKind=''">Close</button>
    </div>
    <div class="p-4 space-y-4">
      <template x-if="!createKind">
        <div class="space-y-3">
          <p class="text-xs text-zinc-500">VPN is set on the folder or the entry. Choose WireGuard and paste the full config.</p>
          <div class="grid grid-cols-2 gap-2">
            <button type="button" @click="createKind='folder'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">Folder</button>
            <button type="button" @click="createKind='rdp'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">RDP</button>
            <button type="button" @click="createKind='ssh'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">SSH</button>
            <button type="button" @click="createKind='web'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">Web</button>
            <button type="button" @click="createKind='credential'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">Credential</button>
            <button type="button" @click="createKind='sync'" class="text-left px-3 py-2.5 rounded-lg bg-zinc-950 border border-zinc-800 hover:border-emerald-700/60 text-sm">Bitwarden Sync</button>
          </div>
        </div>
      </template>
      <template x-if="createKind === 'folder'">
        <form method="POST" action="{{.CreatePrefix}}/folders" class="space-y-3">
          <input type="hidden" name="org_id" value="{{.CatalogOrgID}}"/>
          <input type="hidden" name="parent_id" value="{{.CreateParentID}}"/>
          <p class="text-xs text-zinc-500">New folder. Paste a WireGuard config afterwards on the folder page (VPN: this folder).</p>
          <input name="name" placeholder="Folder name" required autofocus class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <div class="flex gap-2">
            <button class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Create folder</button>
            <button type="button" class="px-3 py-2 text-xs text-zinc-500" @click="createKind=''">Back</button>
          </div>
        </form>
      </template>
      <template x-if="createKind && createKind !== 'folder'">
        <form method="POST" action="{{.CreatePrefix}}/items" class="space-y-3">
          <input type="hidden" name="org_id" value="{{.CatalogOrgID}}"/>
          <input type="hidden" name="folder_id" value="{{.CreateParentID}}"/>
          <input type="hidden" name="type" :value="createKind"/>
          <input type="hidden" name="vpn_mode" :value="createKind === 'credential' || createKind === 'sync' ? 'none' : 'inherit'"/>
          <p class="text-xs text-zinc-500" x-show="createKind !== 'credential' && createKind !== 'sync'">VPN inherits from the folder. Override with a pasted config on the entry later.</p>
          <p class="text-xs text-zinc-500" x-show="createKind === 'credential'">Reusable username, password, or SSH key. Sessions can search this name (e.g. #ARCNET_SSH).</p>
          <input name="name" placeholder="Name" required autofocus class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="host" placeholder="Host" x-show="createKind === 'rdp' || createKind === 'ssh'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="port" placeholder="Port" x-show="createKind === 'rdp' || createKind === 'ssh'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="username" placeholder="Username (optional)" x-show="createKind === 'rdp' || createKind === 'ssh' || createKind === 'credential'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <select name="cred_kind" x-model="credKind" x-show="createKind === 'credential'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
            <option value="password">Username + password</option>
            <option value="ssh_key">SSH key</option>
          </select>
          <input name="password" type="password" placeholder="Password" x-show="createKind === 'credential' && credKind === 'password'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <textarea name="public_key" placeholder="SSH public key" rows="2" x-show="createKind === 'credential' && credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs"></textarea>
          <textarea name="private_key" placeholder="SSH private key" rows="3" x-show="createKind === 'credential' && credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs"></textarea>
          <input name="passphrase" type="password" placeholder="Key passphrase (optional)" x-show="createKind === 'credential' && credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="url" placeholder="https://…" x-show="createKind === 'web'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="vault_url" type="url" placeholder="Vaultwarden URL" x-show="createKind === 'sync'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <input name="email" type="email" placeholder="Vaultwarden email" x-show="createKind === 'sync'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
          <div class="flex gap-2">
            <button class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Create</button>
            <button type="button" class="px-3 py-2 text-xs text-zinc-500" @click="createKind=''">Back</button>
          </div>
        </form>
      </template>
    </div>
  </div>
</div>
<div x-show="$store.catalog && $store.catalog.menu.open" x-cloak class="fixed z-[90] min-w-[10rem] py-1 rounded-lg border border-zinc-700 bg-zinc-900 shadow-xl"
  :style="'left:' + $store.catalog.menu.x + 'px; top:' + $store.catalog.menu.y + 'px'"
  @click.outside="$store.catalog.closeMenu()">
  <button type="button" class="block w-full text-left px-3 py-1.5 text-sm text-zinc-200 hover:bg-zinc-800" @click="$store.catalog.menuEdit()">Edit</button>
  <button type="button" class="block w-full text-left px-3 py-1.5 text-sm text-red-300 hover:bg-red-950/60" @click="$store.catalog.menuDelete()">Delete</button>
</div>
<div x-show="$store.catalog && $store.catalog.pendingDelete" x-cloak class="fixed inset-0 z-[100] bg-black/60 flex items-center justify-center" @click.self="$store.catalog.cancelDelete()" @keydown.escape.window="$store.catalog.cancelDelete()">
  <div class="bg-zinc-900 border border-zinc-700 rounded-xl p-4 w-full max-w-sm mx-4 shadow-xl">
    <p class="text-sm text-zinc-200" x-text="$store.catalog.pendingDeleteMsg"></p>
    <p class="text-xs text-red-400 mt-2" x-show="$store.catalog.deleteError" x-text="$store.catalog.deleteError"></p>
    <div class="flex justify-end gap-2 mt-4">
      <button type="button" class="text-xs px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-200" @click="$store.catalog.cancelDelete()">Cancel</button>
      <button type="button" class="text-xs px-3 py-1.5 rounded-md bg-red-950/80 hover:bg-red-900/80 border border-red-800 text-red-200" :disabled="$store.catalog.busyDelete" @click="$store.catalog.confirmDelete()">Delete</button>
    </div>
  </div>
</div>
<div x-show="paletteOpen" x-cloak class="fixed inset-0 bg-black/60 flex items-start justify-center pt-24 z-50" @click.self="paletteOpen=false">
  <div class="bg-zinc-900 border border-zinc-700 rounded-lg w-full max-w-lg shadow-xl">
    <input type="search" name="q" placeholder="Search folders and items…" class="w-full bg-transparent px-4 py-3 outline-none border-b border-zinc-800"
      hx-get="/api/search" hx-trigger="keyup changed delay:200ms" hx-target="#palette-results"/>
    <div id="palette-results" class="max-h-64 overflow-auto"></div>
  </div>
</div>
<script>
document.addEventListener('alpine:init', function() {
  Alpine.store('catalog', catalogSelectStore());
});
function catalogSelectStore() {
  return {
    selected: {},
    lastKey: '',
    menu: { open: false, x: 0, y: 0, key: '', href: '', name: '' },
    key: function(kind, id) { return kind + ':' + id; },
    rowKey: function(row) { return this.key(row.kind === 'folder' ? 'folder' : 'item', row.id); },
    count: function() { return Object.keys(this.selected).length; },
    has: function(kind, id) { return !!this.selected[this.key(kind, id)]; },
    hasRow: function(row) { return !!this.selected[this.rowKey(row)]; },
    clear: function() { this.selected = {}; this.lastKey = ''; this.closeMenu(); },
    closeMenu: function() { this.menu.open = false; },
    deleteURL: function() {
      return document.body.getAttribute('data-catalog') === 'private' ? '/vault/catalog/delete' : '/catalog/delete';
    },
    toggleKey: function(key) {
      var next = Object.assign({}, this.selected);
      if (next[key]) delete next[key]; else next[key] = true;
      this.selected = next;
      this.lastKey = key;
    },
    selectOnly: function(key) {
      var next = {};
      next[key] = true;
      this.selected = next;
      this.lastKey = key;
    },
    selectRange: function(keys, fromKey, toKey) {
      var a = keys.indexOf(fromKey), b = keys.indexOf(toKey);
      if (a < 0) a = b;
      if (b < 0) b = a;
      if (a < 0) return;
      if (a > b) { var t = a; a = b; b = t; }
      var next = Object.assign({}, this.selected);
      for (var i = a; i <= b; i++) next[keys[i]] = true;
      this.selected = next;
      this.lastKey = toKey;
    },
    fromEl: function(el) {
      return { kind: el.getAttribute('data-kind'), id: el.getAttribute('data-id'), href: el.getAttribute('data-href'), name: el.getAttribute('data-name') || '' };
    },
    gridKeys: function(el) {
      var grid = el && el.closest ? el.closest('[data-catalog-grid]') : null;
      if (!grid) return [];
      return Array.prototype.map.call(grid.querySelectorAll('[data-sel]'), function(n) { return n.getAttribute('data-sel'); });
    },
    typingTarget: function(el) {
      if (!el) return false;
      var tag = (el.tagName || '').toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
      return !!el.isContentEditable;
    },
    pendingDelete: false,
    pendingDeleteMsg: '',
    busyDelete: false,
    deleteError: '',
    visibleKeys: function() {
      var seen = {}, keys = [];
      document.querySelectorAll('[data-sel]').forEach(function(el) {
        var k = el.getAttribute('data-sel');
        if (k && !seen[k]) { seen[k] = true; keys.push(k); }
      });
      return keys;
    },
    selectAll: function(keys) {
      var next = {};
      (keys || []).forEach(function(k) { if (k) next[k] = true; });
      this.selected = next;
      this.lastKey = keys && keys.length ? keys[keys.length - 1] : '';
    },
    selectAllVisible: function() { this.selectAll(this.visibleKeys()); },
    allVisibleSelected: function() {
      var keys = this.visibleKeys();
      if (!keys.length) return false;
      for (var i = 0; i < keys.length; i++) {
        if (!this.selected[keys[i]]) return false;
      }
      return true;
    },
    toggleAllVisible: function() {
      if (this.allVisibleSelected()) this.clear();
      else this.selectAllVisible();
    },
    onEscape: function() {
      if (this.pendingDelete) { this.cancelDelete(); return; }
      this.clear();
    },
    cancelDelete: function() {
      this.pendingDelete = false;
      this.busyDelete = false;
    },
    confirmDelete: function() {
      if (this.busyDelete) return;
      this.submitDelete();
    },
    deleteSelected: function() {
      if (this.count() === 0) return;
      this.closeMenu();
      this.deleteError = '';
      var n = this.count();
      this.pendingDeleteMsg = n === 1 ? 'Delete this entry? Folders also delete their contents.' : 'Delete ' + n + ' entries? Folders also delete their contents.';
      this.pendingDelete = true;
    },
    submitDelete: function() {
      var self = this;
      if (self.count() === 0 || self.busyDelete) return;
      self.busyDelete = true;
      var body = new URLSearchParams();
      body.set('return', location.pathname + location.search);
      Object.keys(self.selected).forEach(function(sel) { body.append('sel', sel); });
      fetch(self.deleteURL(), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        credentials: 'same-origin',
        redirect: 'follow'
      }).then(function(res) {
        if (res.redirected || res.ok) {
          window.location.href = res.url;
          return;
        }
        return res.text().then(function(t) {
          self.busyDelete = false;
          self.deleteError = (t || '').replace(/<[^>]+>/g, ' ').trim() || ('Delete failed (' + res.status + ')');
        });
      }).catch(function(err) {
        self.busyDelete = false;
        self.deleteError = String(err);
      });
    },
    openOnDoubleClick: function() {
      try {
        var v = localStorage.getItem('remotely.openOnClick');
        if (v === 'single') return false;
        return v !== 'single';
      } catch (e) { return true; }
    },
    handleEntryPointer: function(ev, row, orderedKeys) {
      var key = this.rowKey(row);
      if (ev.shiftKey && this.lastKey && orderedKeys && orderedKeys.length) {
        ev.preventDefault();
        this.selectRange(orderedKeys, this.lastKey, key);
        return 'select';
      }
      if (ev.metaKey || ev.ctrlKey) {
        ev.preventDefault();
        this.toggleKey(key);
        return 'select';
      }
      if (ev.type === 'click' && ev.detail > 1) {
        ev.preventDefault();
        return 'ignore';
      }
      if (this.openOnDoubleClick()) {
        if (ev.type === 'dblclick') return 'activate';
        ev.preventDefault();
        this.selectOnly(key);
        return 'select';
      }
      if (ev.type === 'dblclick') {
        ev.preventDefault();
        return 'ignore';
      }
      return 'activate';
    },
    onEntryEvent: function(ev, row, orderedKeys) {
      if (this.handleEntryPointer(ev, row, orderedKeys) === 'activate') this.activateEntry(ev, row);
    },
    activateEntry: function(ev, row) {
      if (!row) return;
      ev.preventDefault();
      var kind = String(row.kind || '').toLowerCase();
      var canConnect = document.body.getAttribute('data-connect') === '1';
      if (canConnect && (kind === 'ssh' || kind === 'web' || kind === 'rdp' || kind === 'vpn') && row.id) {
        if (kind === 'web') remotelyBusy(true, 'Opening…', 'Loading the page in the session dock');
        else remotelyBusy(true, 'Connecting…', 'Resolving credentials and opening the session');
        if (window.htmx) window.htmx.ajax('POST', '/items/' + row.id + '/connect', {swap: 'none'});
        return;
      }
      if (row.href) location.href = row.href;
    },
    click: function(ev, row, orderedKeys) {
      var action = this.handleEntryPointer(ev, row, orderedKeys);
      if (action === 'activate') this.activateEntry(ev, row);
      return action !== 'activate';
    },
    openMenu: function(ev, row) {
      var key = this.rowKey(row);
      if (!this.selected[key]) this.selectOnly(key);
      var x = ev.clientX, y = ev.clientY;
      if (x + 160 > window.innerWidth) x = window.innerWidth - 170;
      if (y + 80 > window.innerHeight) y = window.innerHeight - 90;
      this.menu = { open: true, x: x, y: y, key: key, href: row.href || '', name: row.name || '' };
    },
    editHref: function(href) {
      if (!href) return '';
      return href + (href.indexOf('?') >= 0 ? '&' : '?') + 'edit=1';
    },
    editSelected: function() {
      var keys = Object.keys(this.selected);
      if (keys.length !== 1) return;
      var parts = keys[0].split(':');
      var href = (this.menu.href && this.menu.key === keys[0]) ? this.menu.href : '';
      if (!href) {
        var prefix = document.body.getAttribute('data-catalog') === 'private' ? '/vault' : '';
        href = prefix + (parts[0] === 'folder' ? '/folders/' : '/items/') + parts[1];
      }
      location.href = this.editHref(href);
    },
    menuEdit: function() {
      var href = this.menu.href;
      this.closeMenu();
      if (href) location.href = this.editHref(href);
    },
    menuDelete: function() {
      this.closeMenu();
      this.deleteSelected();
    },
    onDeleteKey: function(ev) {
      if (this.typingTarget(ev.target) || this.count() === 0 || this.pendingDelete) return;
      ev.preventDefault();
      this.deleteSelected();
    }
  };
}
function clickPref() {
  function read() {
    try {
      var v = localStorage.getItem('remotely.openOnClick');
      if (v === 'single' || v === 'double') return v;
    } catch (e) {}
    return 'double';
  }
  return {
    openOn: read(),
    setOpenOn: function(v) {
      this.openOn = v === 'single' ? 'single' : 'double';
      try { localStorage.setItem('remotely.openOnClick', this.openOn); } catch (e) {}
    }
  };
}
function applyVaultHit(el) {
  var form = el && el.closest ? el.closest('form') : null;
  if (!form) return;
  var id = el.getAttribute('data-id') || '';
  var name = el.getAttribute('data-name') || '';
  var source = el.getAttribute('data-source') || '';
  var modeEl = form.querySelector('[name=credential_mode]');
  var mode = modeEl ? modeEl.value : '';
  var cid = document.getElementById('credential-cipher-id');
  var linkedName = document.getElementById('linked-vault-name');
  var searchField = null;
  form.querySelectorAll('[name=vault_search]').forEach(function(inp) {
    if (inp.id !== 'linked-vault-name') searchField = inp;
  });
  if (source === 'catalog') {
    if (searchField) { searchField.disabled = false; searchField.value = name; }
    return;
  }
  if (mode === 'linked') {
    if (cid) { cid.disabled = false; cid.value = id; }
    if (linkedName) { linkedName.disabled = false; linkedName.value = name; }
    var label = document.getElementById('linked-vault-label');
    if (label) label.textContent = 'Linked: ' + name + (source ? ' · ' + source : '');
  } else if (searchField) {
    searchField.disabled = false;
    searchField.value = name;
  }
}
function parseCatalogTree() {
  try {
    var el = document.getElementById('catalog-tree-data');
    if (!el) return [];
    var raw = (el.textContent || '').trim() || '[]';
    var data = JSON.parse(raw);
    // Defend against accidental double-encoding (JSON string containing JSON).
    if (typeof data === 'string') {
      data = JSON.parse(data);
    }
    return Array.isArray(data) ? data : [];
  } catch (e) {
    console.warn('catalog tree parse failed', e);
    return [];
  }
}
function catalogSidebar(tree) {
  tree = Array.isArray(tree) ? tree : [];
  const icons = {
    search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    folder: '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    monitor: '<rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/>',
    terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/>',
    globe: '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
    shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    'key-round': '<path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/>',
    'refresh-cw': '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
    server: '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
    file: '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>'
  };
  function collectOpen(nodes, open) {
    function walk(list, ancestors) {
      (list || []).forEach(function(n) {
        var path = ancestors.concat([n.id]);
        if (n.kind === 'folder' && open[n.id] === undefined) {
          open[n.id] = false;
        }
        if (n.active || (n.children || []).some(function(c) { return c.active; })) {
          path.forEach(function(id) { open[id] = true; });
        }
        walk(n.children || [], path);
      });
    }
    walk(nodes, []);
  }
  function nodeMatches(n, qq) {
    if (!qq) return true;
    if ((n.name || '').toLowerCase().indexOf(qq) !== -1) return true;
    return (n.children || []).some(function(c) { return nodeMatches(c, qq); });
  }
  function flatten(nodes, open, qq, depth, out) {
    (nodes || []).forEach(function(n) {
      if (!nodeMatches(n, qq)) return;
      out.push({
        id: n.id, name: n.name, href: n.href, kind: n.kind, icon: n.icon || 'file',
        active: !!n.active, depth: depth, hasChildren: !!(n.children && n.children.length)
      });
      if (n.kind === 'folder' && (!!qq || open[n.id])) {
        flatten(n.children || [], open, qq, depth + 1, out);
      }
    });
    return out;
  }
  var initialOpen = {};
  collectOpen(tree, initialOpen);
  return {
    tree: tree,
    q: '',
    open: initialOpen,
    flat: flatten(tree, initialOpen, '', 0, []),
    init: function() {
      var self = this;
      this.$watch('q', function() { self.refreshFlat(); });
    },
    refreshFlat: function() {
      var qq = (this.q || '').trim().toLowerCase();
      this.flat = flatten(this.tree, this.open, qq, 0, []);
    },
    isOpen: function(id) {
      if ((this.q || '').trim()) return true;
      return !!this.open[id];
    },
    toggle: function(id) {
      if ((this.q || '').trim()) return;
      this.open[id] = !this.open[id];
      this.refreshFlat();
    },
    iconSvg: function(name) {
      var path = icons[name] || icons.file;
      return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-4 h-4">' + path + '</svg>';
    },
    onRowClick: function(ev, row) {
      var keys = this.flat.map(function(r) { return Alpine.store('catalog').rowKey(r); });
      Alpine.store('catalog').onEntryEvent(ev, row, keys);
    }
  };
}
</script>
<script>
(function(){
  function hideBusy(){ if (window.remotelyBusy) remotelyBusy(false); }
  function setConnectError(msg){
    var el = document.getElementById('connect-error');
    if (!el) return;
    if (!msg) { el.classList.add('hidden'); el.textContent=''; return; }
    el.textContent = msg;
    el.classList.remove('hidden');
  }
  function showConnectError(msg){ hideBusy(); setConnectError(msg); }
  window.setConnectError = setConnectError;
  function credPayload(ev){
    var d = ev && ev.detail;
    if (!d) return {};
    if (d.itemId || d.host || d.username) return d;
    if (d.value && typeof d.value === 'object') return d.value;
    return d;
  }
  function openCredPrompt(info){
    hideBusy();
    setConnectError('');
    info = info || {};
    var modal = document.getElementById('connect-cred-modal');
    var form = document.getElementById('connect-cred-form');
    var host = document.getElementById('connect-cred-host');
    var user = document.getElementById('connect-cred-user');
    var pass = document.getElementById('connect-cred-pass');
    if (!modal || !form) return;
    var id = info.itemId || info.itemID || '';
    form.setAttribute('hx-post', '/items/' + id + '/connect');
    form.setAttribute('action', '/items/' + id + '/connect');
    if (window.htmx) window.htmx.process(form);
    host.textContent = info.host ? ('Host: ' + info.host) : '';
    user.value = '';
    pass.value = '';
    modal.classList.remove('hidden');
    modal.classList.add('flex');
    setTimeout(function(){ user.focus(); }, 30);
  }
  function closeCredPrompt(){
    var modal = document.getElementById('connect-cred-modal');
    if (modal) { modal.classList.add('hidden'); modal.classList.remove('flex'); }
    var user = document.getElementById('connect-cred-user');
    var pass = document.getElementById('connect-cred-pass');
    if (user) user.value = '';
    if (pass) pass.value = '';
  }
  window.openCredPrompt = openCredPrompt;
  window.closeCredPrompt = closeCredPrompt;
  document.body.addEventListener('sessionOpen', function(){ hideBusy(); setConnectError(''); closeCredPrompt(); });
  document.body.addEventListener('sshSession', function(){ hideBusy(); setConnectError(''); closeCredPrompt(); });
  document.body.addEventListener('connectDone', function(){ hideBusy(); closeCredPrompt(); });
  document.body.addEventListener('needCredentials', function(ev){ openCredPrompt(credPayload(ev)); });
  document.body.addEventListener('sessionError', function(ev){
    var d = ev.detail;
    closeCredPrompt();
    showConnectError(typeof d === 'string' ? d : (d && (d.value || d.message)) || 'connect failed');
  });
  ['htmx:afterRequest','htmx:sendError','htmx:responseError','htmx:timeout','htmx:abort'].forEach(function(name){
    document.body.addEventListener(name, hideBusy);
  });
  document.addEventListener('keydown', function(ev){
    if (ev.key === 'Escape') closeCredPrompt();
  });
  var boot = document.getElementById('connect-cred-boot');
  if (boot && boot.getAttribute('data-open') === '1') {
    openCredPrompt({itemId: boot.getAttribute('data-item'), host: boot.getAttribute('data-host'), kind: boot.getAttribute('data-kind')});
  }
})();
</script>
<script>
(function(){
  if (!document.getElementById('session-dock')) return;
  var tabs = {};
  var active = '';
  function $(id){ return document.getElementById(id); }
  function proto(){ return location.protocol === 'https:' ? 'wss:' : 'ws:'; }
  function showError(msg){
    var el = $('session-error');
    if (!el) return;
    if (!msg) { el.classList.add('hidden'); el.textContent=''; return; }
    el.textContent = msg; el.classList.remove('hidden');
  }
  function showDock(on){
    var dock = $('session-dock'), page = $('page-content');
    if (!dock) return;
    dock.classList.toggle('hidden', !on);
    if (page) page.classList.toggle('hidden', on);
  }
  function fit(t){
    try { if (t && t.fit) t.fit.fit(); } catch (e) {}
    if (t && t.term && t.ws && t.ws.readyState === 1) {
      t.ws.send(JSON.stringify({type:'resize', cols: t.term.cols, rows: t.term.rows}));
    }
  }
  function activate(id){
    active = id;
    Object.keys(tabs).forEach(function(k){
      var t = tabs[k];
      if (t.pane) t.pane.classList.toggle('hidden', k !== id);
      if (t.tab) t.tab.classList.toggle('bg-zinc-700', k === id);
      if (t.tab) t.tab.classList.toggle('text-emerald-300', k === id);
    });
    if (tabs[id]) fit(tabs[id]);
  }
  function closeTab(id){
    var t = tabs[id];
    if (!t) return;
    try { if (t.ws) t.ws.close(); } catch (e) {}
    try { if (t.term) t.term.dispose(); } catch (e) {}
    if (t.pane) t.pane.remove();
    if (t.tab) t.tab.remove();
    delete tabs[id];
    fetch('/sessions/'+id+'/close', {method:'POST'});
    var ids = Object.keys(tabs);
    if (!ids.length) { showDock(false); return; }
    if (active === id) activate(ids[0]);
  }
  function addTab(info){
    var tab = document.createElement('button');
    tab.type = 'button';
    tab.className = 'flex items-center gap-2 px-3 py-1 rounded bg-zinc-800 hover:bg-zinc-700 shrink-0';
    tab.innerHTML = '<span></span><span class="text-zinc-500 hover:text-red-400" data-close="1">×</span>';
    tab.firstChild.textContent = info.title || (info.kind === 'web' ? 'Web' : 'SSH');
    tab.addEventListener('click', function(ev){
      if (ev.target && ev.target.getAttribute('data-close')) { ev.stopPropagation(); closeTab(info.id); return; }
      activate(info.id);
    });
    $('session-tabs').appendChild(tab);
    return tab;
  }
  function openWebSession(info){
    showDock(true);
    var tab = addTab(info);
    var pane = document.createElement('div');
    pane.className = 'absolute inset-0 flex flex-col bg-zinc-950';
    var bar = document.createElement('div');
    bar.className = 'flex items-center gap-2 px-2 py-1.5 bg-zinc-900 border-b border-zinc-800 shrink-0';
    var urlBox = document.createElement('input');
    urlBox.type = 'text';
    urlBox.readOnly = true;
    urlBox.value = info.url || '';
    urlBox.className = 'flex-1 min-w-0 px-2 py-1 rounded bg-zinc-950 border border-zinc-800 text-xs font-mono text-zinc-300';
    var reload = document.createElement('button');
    reload.type = 'button';
    reload.className = 'text-xs px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 border border-zinc-700';
    reload.textContent = 'Reload';
    var ext = document.createElement('a');
    ext.href = info.url || '#';
    ext.target = '_blank';
    ext.rel = 'noopener';
    ext.className = 'text-xs px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 border border-zinc-700';
    ext.textContent = 'External';
    ext.title = 'Open in system browser';
    bar.appendChild(urlBox);
    bar.appendChild(reload);
    bar.appendChild(ext);
    var frame = document.createElement('iframe');
    frame.className = 'flex-1 w-full min-h-0 border-0 bg-white';
    frame.setAttribute('sandbox', 'allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-downloads allow-modals allow-same-origin');
    frame.setAttribute('allow', 'clipboard-read; clipboard-write; fullscreen');
    frame.referrerPolicy = 'no-referrer-when-downgrade';
    frame.src = info.url || 'about:blank';
    pane.appendChild(bar);
    pane.appendChild(frame);
    $('session-terms').appendChild(pane);
    reload.addEventListener('click', function(){ try { frame.src = frame.src; } catch (e) { frame.src = info.url; } });
    tabs[info.id] = {kind:'web', pane:pane, tab:tab, iframe:frame};
    activate(info.id);
  }
  function openSSHSession(info){
    if (typeof Terminal === 'undefined') { showError('xterm failed to load'); return; }
    showDock(true);
    var tab = addTab(info);
    var pane = document.createElement('div');
    pane.className = 'absolute inset-0 p-1';
    $('session-terms').appendChild(pane);
    var term = new Terminal({cursorBlink:true, fontSize:13, theme:{background:'#09090b', foreground:'#e4e4e7'}});
    var fitAddon = null;
    try {
      var Fit = (window.FitAddon && window.FitAddon.FitAddon) || window.FitAddon;
      if (Fit) { fitAddon = new Fit(); term.loadAddon(fitAddon); }
    } catch (e) {}
    term.open(pane);
    var ws = new WebSocket(proto()+'//'+location.host+'/sessions/'+info.id+'/ws');
    ws.binaryType = 'arraybuffer';
    ws.onmessage = function(ev){
      if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data));
      else term.write(ev.data);
    };
    ws.onerror = function(){ showError('SSH socket error'); };
    ws.onclose = function(){ term.write('\r\n\x1b[90m[disconnected]\x1b[0m'); };
    term.onData(function(data){ if (ws.readyState === 1) ws.send(data); });
    tabs[info.id] = {kind:'ssh', term:term, ws:ws, pane:pane, tab:tab, fit:fitAddon};
    activate(info.id);
    setTimeout(function(){ fit(tabs[info.id]); term.focus(); }, 50);
  }
  function openSession(info){
    if (!info || !info.id) return;
    showError('');
    if (tabs[info.id]) { showDock(true); activate(info.id); return; }
    if (info.kind === 'web') { openWebSession(info); return; }
    openSSHSession(info);
  }
  function onSessionEvent(ev){
    var d = ev.detail;
    if (d && d.id) openSession(d);
  }
  document.body.addEventListener('sessionOpen', onSessionEvent);
  document.body.addEventListener('sshSession', onSessionEvent);
  document.body.addEventListener('sessionError', function(ev){
    var msg = typeof ev.detail === 'string' ? ev.detail : (ev.detail && ev.detail.value) || 'connect failed';
    if (Object.keys(tabs).length) { showDock(true); showError(msg); }
  });
  window.addEventListener('resize', function(){ if (tabs[active]) fit(tabs[active]); });
  var params = new URLSearchParams(location.search);
  if (params.get('session')) {
    openSession({id: params.get('session'), title: params.get('title') || 'Session', kind: params.get('kind') || 'ssh', url: params.get('url') || ''});
  }
})();
</script>
</body></html>{{end}}

{{define "login"}}<!DOCTYPE html>
<html lang="en" class="dark"><head><meta charset="UTF-8"/><title>Login · Remotely</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>[x-cloak]{display:none !important}</style></head>
<body class="bg-zinc-950 text-zinc-100 min-h-screen flex items-center justify-center">
{{template "busy_script"}}
{{template "busy_overlay"}}
<form method="POST" action="/login" class="w-full max-w-sm space-y-4 bg-zinc-900 p-8 rounded-lg border border-zinc-800">
  <h1 class="text-lg font-semibold">Remotely Sign In</h1>
  {{if .Error}}<p class="text-red-400 text-sm">{{.Error}}</p>{{end}}
  <input name="email" type="email" value="{{.Email}}" placeholder="Email" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
  <input name="password" type="password" placeholder="Password" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
  {{if .TOTP}}<input name="totp" placeholder="TOTP code" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>{{end}}
  <button class="w-full py-2 bg-emerald-600 hover:bg-emerald-500 rounded font-medium">Sign in</button>
  <p class="text-xs text-zinc-500">Dev: admin@localhost / admin</p>
</form></body></html>{{end}}

{{define "datasources"}}<!DOCTYPE html>
<html lang="en" class="dark"><head><meta charset="UTF-8"/><title>Datasources · Remotely</title>
<script src="https://cdn.tailwindcss.com"></script>
<script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
<style>[x-cloak]{display:none !important}</style></head>
<body class="bg-zinc-950 text-zinc-100 min-h-screen flex items-start justify-center py-12 px-4">
{{template "busy_script"}}
{{template "busy_overlay"}}
<div class="w-full max-w-5xl">{{template "datasources_body" .}}</div>
</body></html>{{end}}

{{define "connect_cred_modal"}}
<style>#connect-cred-modal.hidden{display:none !important}</style>
<div id="connect-cred-modal" class="hidden fixed inset-0 z-[90] bg-black/60 items-start justify-center pt-24 p-4" onclick="if(event.target===this)closeCredPrompt()">
  <form id="connect-cred-form" method="POST" action="/items/connect" hx-post="/items/connect" hx-swap="none" hx-on::after-request="remotelyBusy(false)"
    class="bg-zinc-900 border border-zinc-700 rounded-xl w-full max-w-sm shadow-xl p-4 space-y-3"
    @submit="remotelyBusy(true, 'Connecting…', 'Signing in')">
    <div class="flex items-start justify-between gap-3">
      <div>
        <h2 class="text-sm font-medium text-zinc-100">Sign in</h2>
        <p class="text-xs text-zinc-500 mt-1" id="connect-cred-host"></p>
      </div>
      <button type="button" class="text-xs text-zinc-500 hover:text-zinc-200" onclick="closeCredPrompt()">Close</button>
    </div>
    <p class="text-xs text-zinc-500">Enter the username and password for this host.</p>
    <input name="connect_username" id="connect-cred-user" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Username" required
      class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
    <input name="connect_password" id="connect-cred-pass" type="password" autocomplete="off" placeholder="Password" required
      class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
    <div class="flex justify-end gap-2 pt-1">
      <button type="button" class="text-xs px-3 py-1.5 rounded-md text-zinc-400 hover:text-zinc-100" onclick="closeCredPrompt()">Cancel</button>
      <button class="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Connect</button>
    </div>
  </form>
</div>
{{end}}

{{define "busy_overlay"}}
<style>#remotely-busy.hidden{display:none !important}</style>
<div id="remotely-busy" class="hidden fixed inset-0 z-[80] bg-zinc-950/75 backdrop-blur-[2px] items-center justify-center p-4" role="status" aria-live="polite" aria-hidden="true" onclick="if(event.target===this)remotelyBusy(false)">
  <div class="flex flex-col items-center gap-3 px-6 py-5 rounded-xl border border-zinc-700 bg-zinc-900 shadow-2xl max-w-sm text-center">
    <svg class="animate-spin h-8 w-8 text-emerald-400" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="3"/>
      <path class="opacity-90" fill="currentColor" d="M4 12a8 8 0 018-8v3a5 5 0 00-5 5H4z"/>
    </svg>
    <p class="text-sm font-medium text-zinc-100" id="remotely-busy-label">Working…</p>
    <p class="text-xs text-zinc-500 hidden" id="remotely-busy-hint"></p>
    <button type="button" class="text-xs text-zinc-400 hover:text-zinc-100 underline underline-offset-2" onclick="remotelyBusy(false)">Dismiss</button>
  </div>
</div>
{{end}}

{{define "busy_script"}}
<script>
function remotelyBusy(on, label, hint) {
  var el = document.getElementById('remotely-busy');
  var lab = document.getElementById('remotely-busy-label');
  var hn = document.getElementById('remotely-busy-hint');
  if (on && window.setConnectError) setConnectError('');
  if (lab && label) lab.textContent = label;
  if (hn) {
    hn.textContent = hint || '';
    hn.classList.toggle('hidden', !hint);
  }
  if (el) {
    el.classList.toggle('hidden', !on);
    el.classList.toggle('flex', !!on);
    el.setAttribute('aria-hidden', on ? 'false' : 'true');
  }
}
function busyThenSubmit(ev, label, hint) {
  if (!label || !ev || !ev.target) return;
  ev.preventDefault();
  remotelyBusy(true, label, hint);
  var form = ev.target;
  var btn = ev.submitter;
  var go = function() {
    if (btn && btn.name) {
      var i = document.createElement('input');
      i.type = 'hidden';
      i.name = btn.name;
      i.value = btn.value || '1';
      form.appendChild(i);
    }
    HTMLFormElement.prototype.submit.call(form);
  };
  if (window.requestAnimationFrame) requestAnimationFrame(function(){ requestAnimationFrame(go); });
  else setTimeout(go, 50);
}
(function(){
  if (window.__remotelyBusySubmit) return;
  window.__remotelyBusySubmit = true;
  document.addEventListener('submit', function(ev) {
    var form = ev.target;
    if (!form || form.nodeName !== 'FORM') return;
    if (form.getAttribute('hx-post') || form.getAttribute('hx-get')) return;
    var act = form.getAttribute('action') || '';
    var offline = ev.submitter && ev.submitter.getAttribute('name') === 'offline';
    var label = '', hint = '';
    if (act === '/login') {
      label = 'Signing in…';
      hint = 'Checking credentials';
    } else if (/\/datasources\/[^/]+\/connect/.test(act)) {
      label = offline ? 'Opening offline catalog…' : 'Unlocking… signing in and syncing catalog';
      hint = 'Please wait — this can take a minute on a large catalog.';
    } else if (/\/datasources\/[^/]+\/sync/.test(act)) {
      label = 'Syncing catalog…';
      hint = 'Please wait — this can take a minute on a large catalog.';
    } else if (act.indexOf('bitwarden-sync') !== -1 || act.indexOf('/vault/unlock') !== -1) {
      label = 'Syncing from Vaultwarden…';
      hint = 'Please wait — this can take a minute.';
    }
    if (label) busyThenSubmit(ev, label, hint);
  }, true);
})();
</script>
{{end}}

{{define "datasources_body"}}<div class="space-y-5" x-data="{ addOpen: false, editId: '', unlockId: '{{.AutoUnlockID}}' }">
  {{if not .Embedded}}
  <div class="flex flex-wrap items-end justify-between gap-3">
    <div>
      <h2 class="text-lg font-semibold">Datasources</h2>
      <p class="text-sm text-zinc-500 mt-1">Connection servers for catalog sync and vault snapshots. Unlock once per session.</p>
    </div>
  </div>
  {{end}}
  {{if .Error}}<p class="text-red-300 text-sm bg-red-950/50 border border-red-800 rounded-lg px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
  {{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}

  <div class="rounded-xl border border-zinc-800/80 bg-zinc-900/40 overflow-hidden">
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead>
          <tr class="text-left text-[11px] uppercase tracking-wider text-zinc-500 border-b border-zinc-800/80 bg-zinc-950/40">
            <th class="px-4 py-3 font-medium">Name</th>
            <th class="px-3 py-3 font-medium">Server</th>
            <th class="px-3 py-3 font-medium hidden md:table-cell">Email</th>
            <th class="px-3 py-3 font-medium">Status</th>
            <th class="px-3 py-3 font-medium hidden sm:table-cell">Last sync</th>
            <th class="px-4 py-3 font-medium text-right min-w-[14rem]">Actions</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-zinc-800/60">
        {{range .Items}}
          <tr class="align-middle hover:bg-zinc-800/20 transition-colors">
            <td class="px-4 py-3">
              <p class="font-medium text-zinc-100">{{.Name}}</p>
              <p class="text-[11px] text-zinc-500 md:hidden truncate max-w-[10rem]">{{.Email}}</p>
            </td>
            <td class="px-3 py-3 font-mono text-xs text-zinc-400 max-w-[12rem] truncate" title="{{.ServerURL}}">{{.ServerURL}}</td>
            <td class="px-3 py-3 text-zinc-400 hidden md:table-cell">{{.Email}}</td>
            <td class="px-3 py-3">
              <div class="flex flex-wrap gap-1">
                {{if .Active}}<span class="inline-flex px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide bg-emerald-950/60 text-emerald-300 border border-emerald-900/50">Active</span>{{end}}
                {{if .Unlocked}}<span class="inline-flex px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide bg-emerald-950/60 text-emerald-300 border border-emerald-900/50">Unlocked</span>
                {{else}}<span class="inline-flex px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide bg-amber-950/50 text-amber-200 border border-amber-900/50">Locked</span>{{end}}
                {{if .HasCatalog}}<span class="inline-flex px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide bg-zinc-800 text-zinc-400 border border-zinc-700">Offline</span>{{end}}
              </div>
            </td>
            <td class="px-3 py-3 text-xs text-zinc-500 hidden sm:table-cell whitespace-nowrap">{{if .LastSync}}{{.LastSync.Format "2006-01-02 15:04"}}{{else}}never{{end}}</td>
            <td class="px-4 py-3">
              <div class="flex items-center justify-end gap-1.5 flex-wrap">
                <button type="button" @click="unlockId = unlockId === '{{.ID}}' ? '' : '{{.ID}}'; editId = ''"
                  class="px-2.5 py-1.5 rounded-md text-xs font-medium {{if .Unlocked}}bg-zinc-800 hover:bg-zinc-700 text-zinc-300 border border-zinc-700{{else}}bg-emerald-600 hover:bg-emerald-500 text-white{{end}}">
                  {{if .Unlocked}}Re-unlock{{else}}Unlock{{end}}
                </button>
                <form method="POST" action="/datasources/{{.ID}}/sync" class="inline">
                  <button type="submit" class="px-2 py-1.5 rounded-md text-xs text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800 border border-transparent hover:border-zinc-700" title="Sync now">Sync</button>
                </form>
                <button type="button" @click="editId = editId === '{{.ID}}' ? '' : '{{.ID}}'; unlockId = ''; addOpen = false"
                  class="px-2 py-1.5 rounded-md text-xs text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800 border border-transparent hover:border-zinc-700">Edit</button>
                <form method="POST" action="/datasources/{{.ID}}/delete" class="inline" onsubmit="return confirm('Remove this datasource?')">
                  <button type="submit" class="px-2 py-1.5 rounded-md text-xs text-red-400/80 hover:text-red-300 hover:bg-red-950/40">Delete</button>
                </form>
              </div>
            </td>
          </tr>
          <tr x-show="unlockId === '{{.ID}}'" x-cloak class="bg-zinc-950/60">
            <td colspan="6" class="px-4 py-4 border-t border-zinc-800/40">
              <form method="POST" action="/datasources/{{.ID}}/connect" class="flex flex-col gap-3">
                {{if $.Error}}<p class="text-red-300 text-sm bg-red-950/40 border border-red-800/80 rounded-lg px-3 py-2 whitespace-pre-wrap">{{$.Error}}</p>{{end}}
                <div class="flex flex-col lg:flex-row lg:items-end gap-3">
                <div class="flex-1 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 min-w-0">
                  <input name="password" type="password" placeholder="Datasource password" required autofocus
                    class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                  <input name="totp" placeholder="TOTP (optional)" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                  <p class="sm:col-span-2 lg:col-span-3 text-[11px] text-zinc-500">Unlocks catalog + Shared/Private vault for this session. <code class="text-zinc-400">REMOTELY_LOCK_MINUTES=30</code> to auto-lock.</p>
                </div>
                <div class="flex gap-2 shrink-0">
                  <button type="submit" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Unlock</button>
                  <button type="submit" name="offline" value="1" class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm border border-zinc-700">Offline</button>
                  <button type="button" @click="unlockId=''" class="px-3 py-2 text-xs text-zinc-500 hover:text-zinc-300">Cancel</button>
                </div>
                </div>
              </form>
            </td>
          </tr>
          <tr x-show="editId === '{{.ID}}'" x-cloak class="bg-zinc-950/60">
            <td colspan="6" class="px-4 py-4 border-t border-zinc-800/40">
              <form method="POST" action="/datasources" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                <input type="hidden" name="id" value="{{.ID}}"/>
                <input name="name" value="{{.Name}}" placeholder="Name" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                <input name="server_url" type="url" value="{{.ServerURL}}" required class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                <input name="email" type="email" value="{{.Email}}" required class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                <input name="vault_url" type="url" value="{{.VaultURL}}" placeholder="Vaultwarden URL" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
                <div class="sm:col-span-2 lg:col-span-4 flex gap-2 pt-1">
                  <button type="submit" class="px-4 py-2 bg-zinc-700 hover:bg-zinc-600 rounded-lg text-sm">Save changes</button>
                  <button type="button" @click="editId=''" class="px-3 py-2 text-xs text-zinc-500 hover:text-zinc-300">Cancel</button>
                </div>
              </form>
            </td>
          </tr>
        {{else}}
          <tr>
            <td colspan="6" class="px-4 py-10 text-center text-sm text-zinc-500">No datasources yet. Add a connection server below.</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
  </div>

  <div class="border-t border-zinc-800/60 pt-4">
    <button type="button" @click="addOpen = !addOpen; editId = ''; unlockId = ''"
      class="text-sm px-4 py-2 rounded-lg border border-zinc-700 bg-zinc-900 hover:bg-zinc-800 text-zinc-200"
      x-text="addOpen ? 'Cancel' : '+ Add datasource'"></button>
    <div x-show="addOpen" x-cloak class="mt-4 p-4 rounded-xl border border-zinc-800 bg-zinc-900/60">
      <p class="text-xs uppercase tracking-wider text-zinc-500 mb-3">New connection server</p>
      <form method="POST" action="/datasources" class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
        <input name="name" placeholder="Name (e.g. RHW)" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
        <input name="server_url" type="url" placeholder="http://127.0.0.1:8080" required class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
        <input name="email" type="email" placeholder="admin@localhost" required class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
        <input name="vault_url" type="url" placeholder="Vaultwarden URL (optional)" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
        <div class="sm:col-span-2 lg:col-span-4 flex gap-2 pt-1">
          <button type="submit" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Save datasource</button>
        </div>
      </form>
    </div>
  </div>
</div>{{end}}

{{define "dashboard"}}<div class="space-y-6">
{{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
<p class="text-sm text-zinc-500">Choose a folder in the sidebar, or open Settings to import connections.</p>
</div>{{end}}

{{define "settings"}}<div class="max-w-5xl space-y-10">
  {{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded-lg px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
  {{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}

  <section class="space-y-4" id="tools">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500">Tools</p>
      <h2 class="text-lg font-semibold mt-1">Import connections</h2>
      <p class="text-sm text-zinc-500 mt-1">JSON export is imported into Shared or Private — the two catalogs stay separate. Encrypted passwords from the export are not copied.</p>
    </div>
    <form method="POST" action="/import/rdm" enctype="multipart/form-data" class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800 space-y-4">
      <div>
        <p class="text-xs text-zinc-500 mb-2">Import into</p>
        <div class="flex flex-wrap gap-2">
          <label class="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-zinc-700 bg-zinc-950 cursor-pointer has-[:checked]:border-emerald-600 has-[:checked]:bg-emerald-950/30">
            <input type="radio" name="vault" value="shared" checked class="accent-emerald-500"/>
            <span class="text-sm">Shared</span>
          </label>
          <label class="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-zinc-700 bg-zinc-950 cursor-pointer has-[:checked]:border-emerald-600 has-[:checked]:bg-emerald-950/30">
            <input type="radio" name="vault" value="private" class="accent-emerald-500"/>
            <span class="text-sm">Private</span>
          </label>
        </div>
      </div>
      <input type="file" name="file" accept="application/json,.json" required class="block w-full text-sm text-zinc-300"/>
      <button class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Import JSON</button>
    </form>
  </section>

  <section class="space-y-4" id="interface">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500">Settings</p>
      <h2 class="text-lg font-semibold mt-1">Catalog</h2>
      <p class="text-sm text-zinc-500 mt-1">How folders and connections open from the sidebar and folder view.</p>
    </div>
    <div class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800 space-y-3" x-data="clickPref()">
      <p class="text-sm text-zinc-300">Open entries with</p>
      <div class="flex flex-wrap gap-2">
        <label class="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-zinc-700 bg-zinc-950 cursor-pointer"
          :class="openOn === 'single' ? 'border-emerald-600 bg-emerald-950/30' : ''">
          <input type="radio" class="accent-emerald-500" name="open_on_click" value="single" :checked="openOn === 'single'" @change="setOpenOn('single')"/>
          <span class="text-sm">Single click</span>
        </label>
        <label class="inline-flex items-center gap-2 px-3 py-2 rounded-lg border border-zinc-700 bg-zinc-950 cursor-pointer"
          :class="openOn === 'double' ? 'border-emerald-600 bg-emerald-950/30' : ''">
          <input type="radio" class="accent-emerald-500" name="open_on_click" value="double" :checked="openOn === 'double'" @change="setOpenOn('double')"/>
          <span class="text-sm">Double click</span>
        </label>
      </div>
      <p class="text-xs text-zinc-500" x-show="openOn === 'double'">First click selects. Double-click opens the folder or connection (SSH and Web open in the desktop session dock).</p>
      <p class="text-xs text-zinc-500" x-show="openOn === 'single'">A single click opens immediately. Shift/Ctrl-click still selects.</p>
    </div>
  </section>

  <section class="space-y-4" id="datasource">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500">Settings</p>
      <h2 class="text-lg font-semibold mt-1">Datasource</h2>
      <p class="text-sm text-zinc-500 mt-1">{{if .Desktop}}Connection servers for catalog sync and vault snapshots. Unlock once per session.{{else}}This browser is talking to this Remotely server.{{end}}</p>
    </div>
    {{if .Desktop}}
    {{template "datasources_body" .Datasources}}
    {{else}}
    <div class="rounded-xl border border-zinc-800/80 bg-zinc-900/40 overflow-hidden">
      <div class="px-4 py-3 flex flex-wrap items-center justify-between gap-3">
        <div>
          <p class="font-medium text-zinc-100">Remotely server</p>
          <p class="text-xs text-zinc-500 font-mono mt-0.5">{{.Host}}</p>
        </div>
        <span class="inline-flex px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wide bg-emerald-950/60 text-emerald-300 border border-emerald-900/50">Active</span>
      </div>
    </div>
    {{end}}
  </section>

  <section class="space-y-3" id="account">
    <h2 class="text-lg font-semibold">Account</h2>
    <p class="text-sm text-zinc-400">{{if .UserEmail}}{{.UserEmail}}{{else}}Signed in{{end}}</p>
    <div class="flex flex-wrap gap-2">
      <a href="/audit" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">Audit log</a>
      <a href="/settings/totp" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">TOTP</a>
    </div>
  </section>
</div>{{end}}

{{define "import_result"}}<div class="max-w-xl space-y-4">
<h2 class="text-xl">Import finished</h2>
<p class="text-sm text-zinc-400">Imported into <strong class="text-zinc-200">{{if .Vault}}{{.Vault}}{{else}}Shared{{end}}</strong>. Created {{.CreatedFolders}} folders / {{.CreatedItems}} items. Updated {{.UpdatedFolders}} folders / {{.UpdatedItems}} items.</p>
<ul class="text-sm grid grid-cols-2 gap-1 text-zinc-300">
  <li>Folders: {{.Folders}}</li><li>RDP: {{.RDP}}</li>
  <li>SSH: {{.SSH}}</li><li>Web: {{.Web}}</li>
  <li>VPN: {{.VPN}}</li><li>Credentials: {{.Credentials}}</li>
  <li>Sync: {{.Sync}}</li><li>Skipped: {{.Skipped}}</li>
</ul>
{{if .Warnings}}<div class="text-xs text-amber-300 space-y-1 max-h-48 overflow-auto">{{range .Warnings}}<p>{{.}}</p>{{end}}</div>{{end}}
<a href="{{if .Dest}}{{.Dest}}{{else}}/{{end}}" class="inline-block px-4 py-2 bg-emerald-700 rounded text-sm">Open catalog</a>
<a href="/settings#tools" class="inline-block px-4 py-2 text-sm text-zinc-400 hover:text-zinc-200">Back to Settings</a>
</div>{{end}}

{{define "vpn_fields"}}
<select name="provider" x-model="vpnProvider" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
  :disabled="typ !== 'vpn' && vpnMode !== 'specific'">
  <option value="wireguard" {{if ne .Provider "openvpn"}}selected{{end}}>WireGuard</option>
  <option value="openvpn" {{if eq .Provider "openvpn"}}selected{{end}}>OpenVPN</option>
</select>
<input name="config_name" value="{{.ConfigName}}" placeholder="Interface name (optional)"
  class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
  :disabled="typ !== 'vpn' && vpnMode !== 'specific'"/>
<p class="text-xs text-zinc-500" x-show="vpnProvider !== 'openvpn'">Paste the complete WireGuard config — <span class="font-mono">[Interface]</span> and <span class="font-mono">[Peer]</span>.</p>
<p class="text-xs text-zinc-500" x-show="vpnProvider === 'openvpn'">Paste an OpenVPN profile or a config path on this computer.</p>
<textarea name="vpn_config" rows="16" spellcheck="false"
  class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs leading-relaxed"
  placeholder="[Interface]&#10;PrivateKey = …&#10;Address = 10.0.0.2/32&#10;&#10;[Peer]&#10;PublicKey = …&#10;AllowedIPs = 192.168.0.0/16&#10;Endpoint = vpn.example:51820"
  :disabled="typ !== 'vpn' && vpnMode !== 'specific'">{{.ConfigText}}</textarea>
{{end}}

{{define "folder"}}<div class="space-y-6" x-data="{ folderEdit: {{if .Edit}}true{{else}}false{{end}}, vpnMode: '{{if .Folder.VPNMode}}{{.Folder.VPNMode}}{{else}}inherit{{end}}', vpnProvider: '{{if .VPN.Provider}}{{.VPN.Provider}}{{else}}wireguard{{end}}', typ: '' }">
  <div>
    {{if .ShowTitle}}<h2 class="text-2xl font-semibold tracking-tight text-zinc-50">{{.Folder.Name}}</h2>{{end}}
    <div class="{{if .ShowTitle}}mt-2 {{end}}flex flex-wrap items-center gap-2 text-xs text-zinc-400">
      <span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">{{.FolderCount}} folders</span>
      <span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">{{.ItemCount}} entries</span>
      {{if .EffectiveVPN}}<span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-emerald-950/50 border border-emerald-900/60 text-emerald-300">{{vpnBadge .EffectiveVPN}}</span>{{else}}<span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">VPN inherit</span>{{end}}
      {{if .Caps.VaultUnlock}}{{if .Private}}<a href="/vault/logins" class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-700 text-zinc-400 hover:text-emerald-300">Synced logins</a>{{else}}<a href="/vault/shared" class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-700 text-zinc-400 hover:text-emerald-300">Synced logins</a>{{end}}{{end}}
    </div>
  </div>

  {{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded-lg px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
  {{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}

  {{if or .ChildCards .Items}}
  <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3" data-catalog-grid>
    {{range .ChildCards}}
    <div class="relative group rounded-xl border bg-zinc-900/50 hover:bg-zinc-900 p-4 transition-colors"
      data-sel="folder:{{.ID}}" data-kind="folder" data-id="{{.ID}}" data-href="{{$.RoutePrefix}}/folders/{{.ID}}" data-name="{{.Name}}"
      :class="$store.catalog.has('folder', '{{.ID}}') ? 'border-emerald-600/70 ring-1 ring-emerald-500/30' : 'border-zinc-800/80 hover:border-emerald-700/50'"
      @contextmenu.prevent="$store.catalog.openMenu($event, $store.catalog.fromEl($el))">
      <button type="button" class="absolute top-3 right-3 w-4 h-4 flex items-center justify-center rounded border text-[10px] leading-none z-10"
        :class="$store.catalog.has('folder', '{{.ID}}') ? 'border-emerald-500 bg-emerald-600 text-white opacity-100' : 'border-zinc-600 text-transparent opacity-0 group-hover:opacity-100'"
        @click.stop="$store.catalog.toggleKey('folder:{{.ID}}')" title="Select">✓</button>
      <a href="{{$.RoutePrefix}}/folders/{{.ID}}" class="block select-none"
        @click="$store.catalog.onEntryEvent($event, $store.catalog.fromEl($el.closest('[data-sel]')), $store.catalog.gridKeys($el))"
        @dblclick="$store.catalog.onEntryEvent($event, $store.catalog.fromEl($el.closest('[data-sel]')), $store.catalog.gridKeys($el))">
        <div class="flex items-start gap-3">
          <span class="mt-0.5 text-zinc-400 group-hover:text-emerald-400">{{iconLg .IconRef}}</span>
          <div class="min-w-0 flex-1 pr-5">
            <p class="font-medium text-zinc-100 truncate">{{.Name}}</p>
            <p class="text-xs text-zinc-500 mt-1">{{.SubfolderCount}} folders · {{.ItemCount}} entries</p>
          </div>
        </div>
      </a>
    </div>
    {{end}}
    {{range .Items}}
    <div class="relative group rounded-xl border bg-zinc-900/50 hover:bg-zinc-900 p-4 transition-colors"
      data-sel="item:{{.Item.ID}}" data-kind="{{.Item.Type}}" data-id="{{.Item.ID}}" data-href="{{$.RoutePrefix}}/items/{{.Item.ID}}" data-name="{{.Item.Name}}"
      :class="$store.catalog.has('item', '{{.Item.ID}}') ? 'border-emerald-600/70 ring-1 ring-emerald-500/30' : 'border-zinc-800/80 hover:border-emerald-700/50'"
      @contextmenu.prevent="$store.catalog.openMenu($event, $store.catalog.fromEl($el))">
      <button type="button" class="absolute top-3 right-3 w-4 h-4 flex items-center justify-center rounded border text-[10px] leading-none z-10"
        :class="$store.catalog.has('item', '{{.Item.ID}}') ? 'border-emerald-500 bg-emerald-600 text-white opacity-100' : 'border-zinc-600 text-transparent opacity-0 group-hover:opacity-100'"
        @click.stop="$store.catalog.toggleKey('item:{{.Item.ID}}')" title="Select">✓</button>
      <a href="{{$.RoutePrefix}}/items/{{.Item.ID}}" class="block select-none"
        @click="$store.catalog.onEntryEvent($event, $store.catalog.fromEl($el.closest('[data-sel]')), $store.catalog.gridKeys($el))"
        @dblclick="$store.catalog.onEntryEvent($event, $store.catalog.fromEl($el.closest('[data-sel]')), $store.catalog.gridKeys($el))">
        <div class="flex items-start gap-3">
          <span class="mt-0.5 text-zinc-400 group-hover:text-emerald-400">{{iconLg (typeIcon .Item.Type)}}</span>
          <div class="min-w-0 flex-1 pr-5">
            <div class="flex items-center justify-between gap-2">
              <p class="font-medium text-zinc-100 truncate">{{.Item.Name}}</p>
              <span class="text-[10px] uppercase tracking-wide text-zinc-600 shrink-0">{{.Item.Type}}</span>
            </div>
            {{if .Host}}<p class="text-xs text-zinc-500 mt-1 truncate">{{.Host}}{{if .Port}}:{{.Port}}{{end}}</p>{{else}}<p class="text-xs text-zinc-600 mt-1">{{.VPNLabel}}</p>{{end}}
          </div>
        </div>
      </a>
    </div>
    {{end}}
  </div>
  {{else}}
  <div class="rounded-xl border border-dashed border-zinc-800 px-6 py-12 text-center">
    <p class="text-sm text-zinc-400">This folder is empty.</p>
    <p class="text-xs text-zinc-600 mt-1">Use + in the sidebar to add a folder or connection.</p>
  </div>
  {{end}}

  {{if .ShowTitle}}
  <div class="pt-2 space-y-3">
    <div class="flex items-center gap-2">
      <button type="button" @click="folderEdit = !folderEdit" class="text-xs px-3 py-1.5 rounded-md bg-zinc-900 border border-zinc-700 text-zinc-400 hover:text-zinc-200" x-text="folderEdit ? 'Close edit' : 'Edit folder'"></button>
      <form method="POST" action="{{.RoutePrefix}}/catalog/delete" class="inline">
        <input type="hidden" name="return" value="{{.RoutePrefix}}/folders/{{.Folder.ID}}"/>
        <input type="hidden" name="sel" value="folder:{{.Folder.ID}}"/>
        <button type="button" class="text-xs px-3 py-1.5 rounded-md border border-red-900/60 text-red-400/80 hover:text-red-300 hover:bg-red-950/40" @click="$store.catalog.selectOnly('folder:{{.Folder.ID}}'); $store.catalog.deleteSelected()">Delete folder</button>
      </form>
    </div>
    <div x-show="folderEdit" x-cloak class="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
      <p class="text-xs uppercase tracking-wider text-zinc-500 mb-3">Edit folder</p>
      <form method="POST" action="{{.RoutePrefix}}/folders/{{.Folder.ID}}" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
        <input type="hidden" name="row_version" value="{{.Folder.RowVersion}}"/>
        <input name="name" value="{{.Folder.Name}}" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
        <select name="vpn_mode" x-model="vpnMode" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
          <option value="inherit" {{if eqMode .Folder.VPNMode "inherit"}}selected{{end}}>VPN: inherited (parent folder)</option>
          <option value="none" {{if eqMode .Folder.VPNMode "none"}}selected{{end}}>VPN: none</option>
          <option value="specific" {{if eqMode .Folder.VPNMode "specific"}}selected{{end}}>VPN: this folder…</option>
        </select>
        <div class="sm:col-span-2 space-y-2" x-show="vpnMode === 'specific'">
          {{template "vpn_fields" .VPN}}
        </div>
        <button class="sm:col-span-2 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Save changes</button>
      </form>
    </div>
  </div>
  {{end}}
</div>{{end}}

{{define "item"}}<div class="max-w-3xl space-y-6" x-data="{ typ: '{{.Item.Type}}', vpnMode: '{{if .Item.VPNMode}}{{.Item.VPNMode}}{{else}}inherit{{end}}', vpnProvider: '{{if .VPN.Provider}}{{.VPN.Provider}}{{else}}wireguard{{end}}', edit: {{if .Edit}}true{{else}}false{{end}}, runSync: false, credMode: '{{if .CredMode}}{{.CredMode}}{{else}}search{{end}}', credKind: '{{if .CredKind}}{{.CredKind}}{{else}}password{{end}}' }">
  <div class="flex flex-wrap items-start justify-between gap-4">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">{{if eqType .Item.Type "sync"}}Bitwarden Sync{{else if eqType .Item.Type "credential"}}Credential{{else}}{{.Item.Type}}{{end}}</p>
      <h2 class="text-2xl font-semibold tracking-tight text-zinc-50">{{.Item.Name}}</h2>
      {{if eqType .Item.Type "sync"}}<p class="text-sm text-zinc-400 mt-1">Source folder entry for Private vault pulls</p>
      {{else if eqType .Item.Type "credential"}}<p class="text-sm text-zinc-400 mt-1">Reusable username, password, or SSH key for other sessions</p>
      {{if and (not .Username) (not .HasPassword) (not .HasPrivateKey)}}<p class="text-sm text-amber-300 mt-2">No username, password, or private key saved. Sessions that search this name cannot connect until you add secrets here, or a vault login with the same name. RDM import skips encrypted passwords and keys.</p>{{end}}
      {{else}}<p class="text-sm text-zinc-400 mt-1">{{.VPNLabel}}</p>{{end}}
    </div>
    <div class="flex flex-wrap gap-2">
      {{if eqType .Item.Type "sync"}}
      <button type="button" @click="runSync = !runSync" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Run sync</button>
      {{else if and .Caps.Connect (ne (printf "%s" .Item.Type) "credential")}}
      <form method="POST" action="/items/{{.Item.ID}}/connect" hx-post="/items/{{.Item.ID}}/connect" hx-swap="none" hx-on::after-request="remotelyBusy(false)" @submit="remotelyBusy(true, 'Connecting…', 'Resolving credentials and opening the session')"><button class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Connect</button></form>
      {{if .Caps.ActiveVPN}}<form method="POST" action="/vpn/disconnect"><input type="hidden" name="return" value="{{.RoutePrefix}}/items/{{.Item.ID}}"/><button class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm border border-zinc-700">Disconnect VPN</button></form>{{end}}
      {{else if not .Caps.Connect}}<a href="{{.DeepLink}}" class="inline-block px-4 py-2 bg-zinc-800 rounded-lg border border-zinc-600 text-sm">Open in Desktop App</a>{{end}}
      <button type="button" @click="edit = !edit" class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm border border-zinc-700" x-text="edit ? 'Close edit' : 'Edit'"></button>
      <form method="POST" action="{{.RoutePrefix}}/catalog/delete" class="inline">
        <input type="hidden" name="return" value="{{.RoutePrefix}}/items/{{.Item.ID}}"/>
        <input type="hidden" name="sel" value="item:{{.Item.ID}}"/>
        <button type="button" class="px-4 py-2 bg-zinc-800 hover:bg-red-950/50 rounded-lg text-sm border border-zinc-700 hover:border-red-800 text-red-300" @click="$store.catalog.selectOnly('item:{{.Item.ID}}'); $store.catalog.deleteSelected()">Delete</button>
      </form>
    </div>
  </div>

{{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded-lg px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
{{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}
{{if .Caps.ActiveVPN}}<p class="text-sm text-amber-300">VPN tunnel up: {{vpnBadge .Caps.ActiveVPN}} - stays up until Disconnect.</p>{{end}}

  {{if eqType .Item.Type "sync"}}
  <div x-show="runSync" x-cloak class="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4 space-y-3">
    <p class="text-xs text-zinc-500">Pull personal + org logins from Vaultwarden into the encrypted Private/Shared vault snapshot. Master password is not stored.</p>
    <form method="POST" action="{{.RoutePrefix}}/items/{{.Item.ID}}/bitwarden-sync" class="space-y-2">
      <input name="url" type="url" value="{{.VaultURL}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="email" type="email" value="{{.SyncEmail}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="password" type="password" placeholder="Vaultwarden master password" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <button class="w-full py-2.5 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Sync from Vaultwarden</button>
    </form>
  </div>
  {{end}}

  <div x-show="!edit" class="rounded-xl border border-zinc-800/80 bg-zinc-900/40 overflow-hidden">
    <div class="px-4 py-3 border-b border-zinc-800/80 text-xs uppercase tracking-wider text-zinc-500">{{if eqType .Item.Type "sync"}}Sync specs{{else}}Entry specs{{end}}</div>
    <dl class="divide-y divide-zinc-800/60 text-sm">
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Type</dt><dd class="text-zinc-200 uppercase">{{.Item.Type}}</dd></div>
      {{if and (ne (printf "%s" .Item.Type) "sync") (ne (printf "%s" .Item.Type) "credential")}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">VPN</dt><dd class="text-zinc-200 text-right">{{.VPNLabel}}{{if .EffectiveVPN}} <span class="text-zinc-500">({{.EffectiveVPN}})</span>{{end}}</dd></div>
      {{end}}
      {{if or (eqType .Item.Type "rdp") (eqType .Item.Type "ssh")}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Host</dt><dd class="font-mono text-zinc-200">{{if .Host}}{{.Host}}{{else}}—{{end}}{{if .Port}}:{{.Port}}{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Credentials</dt><dd class="text-zinc-200 text-right">
        {{if eq .CredMode "static"}}Static{{if .Username}} · {{.Username}}{{end}}{{if .HasPassword}} · password saved{{end}}
        {{else if eq .CredMode "linked"}}Linked{{if .VaultSearch}} · {{.VaultSearch}}{{end}}{{if .CredSource}} <span class="text-zinc-500">({{.CredSource}})</span>{{end}}
        {{else}}Search{{if .VaultSearch}} · {{.VaultSearch}}{{else}} · vault name{{end}}
        {{end}}
      </dd></div>
      {{end}}
      {{if eqType .Item.Type "credential"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Kind</dt><dd class="text-zinc-200">{{if eq .CredKind "ssh_key"}}SSH key{{else}}Username / password{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Username</dt><dd class="font-mono text-zinc-200">{{if .Username}}{{.Username}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Password</dt><dd class="text-zinc-200">{{if .HasPassword}}saved{{else}}—{{end}}</dd></div>
      {{if or (eq .CredKind "ssh_key") .PublicKey .HasPrivateKey}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Public key</dt><dd class="font-mono text-zinc-200 text-right text-xs break-all max-w-[20rem]">{{if .PublicKeyShort}}{{.PublicKeyShort}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Private key</dt><dd class="text-zinc-200">{{if .HasPrivateKey}}saved{{else}}—{{end}}</dd></div>
      {{if .HasPassphrase}}<div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Passphrase</dt><dd class="text-zinc-200">saved</dd></div>{{end}}
      {{end}}
      {{end}}
      {{if eqType .Item.Type "web"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">URL</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .URL}}{{.URL}}{{else}}—{{end}}</dd></div>
      {{end}}
      {{if eqType .Item.Type "vpn"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Provider</dt><dd class="text-zinc-200">{{if .VPN.Provider}}{{.VPN.Provider}}{{else}}{{.Provider}}{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Endpoint</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .VPN.Endpoint}}{{.VPN.Endpoint}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Address</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .VPN.Addresses}}{{.VPN.Addresses}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Private key</dt><dd class="text-zinc-200">{{if .VPN.HasPrivateKey}}saved{{else}}—{{end}}</dd></div>
      {{end}}
      {{if and (eqMode .Item.VPNMode "specific") (ne (printf "%s" .Item.Type) "vpn") (ne (printf "%s" .Item.Type) "sync") (ne (printf "%s" .Item.Type) "credential")}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">VPN endpoint</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .VPN.Endpoint}}{{.VPN.Endpoint}}{{else}}—{{end}}</dd></div>
      {{end}}
      {{if eqType .Item.Type "sync"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Vaultwarden</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .VaultURL}}{{.VaultURL}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Email</dt><dd class="text-zinc-200">{{if .SyncEmail}}{{.SyncEmail}}{{else}}—{{end}}</dd></div>
      {{if .Notes}}<div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Notes</dt><dd class="text-zinc-200 text-right">{{.Notes}}</dd></div>{{end}}
      {{end}}
    </dl>
  </div>

  <div x-show="edit" x-cloak class="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
    <p class="text-xs uppercase tracking-wider text-zinc-500 mb-3">Edit entry</p>
    <form method="POST" action="{{.RoutePrefix}}/items/{{.Item.ID}}" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
      <input type="hidden" name="org_id" value="{{.Item.OrgID}}"/>
      <input type="hidden" name="folder_id" value="{{.Item.FolderID}}"/>
      <input type="hidden" name="row_version" value="{{.Item.RowVersion}}"/>
      <input name="name" value="{{.Item.Name}}" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="type" x-model="typ" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="rdp" {{if eqType .Item.Type "rdp"}}selected{{end}}>RDP</option>
        <option value="ssh" {{if eqType .Item.Type "ssh"}}selected{{end}}>SSH</option>
        <option value="web" {{if eqType .Item.Type "web"}}selected{{end}}>Web</option>
        <option value="vpn" {{if eqType .Item.Type "vpn"}}selected{{end}}>VPN</option>
        <option value="credential" {{if eqType .Item.Type "credential"}}selected{{end}}>Credential</option>
        <option value="sync" {{if eqType .Item.Type "sync"}}selected{{end}}>Bitwarden Sync</option>
      </select>
      <input name="host" value="{{.Host}}" placeholder="Host" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="port" value="{{if .Port}}{{.Port}}{{end}}" placeholder="Port" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <div class="sm:col-span-2 space-y-2" x-show="typ === 'rdp' || typ === 'ssh'">
        <input type="hidden" name="credential_mode" :value="credMode" :disabled="typ !== 'rdp' && typ !== 'ssh'"/>
        <p class="text-xs uppercase tracking-wider text-zinc-500">Credentials</p>
        <div class="flex gap-1 p-0.5 rounded-lg bg-zinc-950 border border-zinc-800">
          <button type="button" class="flex-1 text-xs px-2 py-1.5 rounded-md" :class="credMode === 'linked' ? 'bg-emerald-600/90 text-white' : 'text-zinc-400 hover:text-zinc-200'" @click="credMode='linked'">Linked</button>
          <button type="button" class="flex-1 text-xs px-2 py-1.5 rounded-md" :class="credMode === 'static' ? 'bg-emerald-600/90 text-white' : 'text-zinc-400 hover:text-zinc-200'" @click="credMode='static'">Static</button>
          <button type="button" class="flex-1 text-xs px-2 py-1.5 rounded-md" :class="credMode === 'search' ? 'bg-emerald-600/90 text-white' : 'text-zinc-400 hover:text-zinc-200'" @click="credMode='search'">Search</button>
        </div>
        <div x-show="credMode === 'linked'" class="space-y-2">
          <p class="text-xs text-zinc-500">Pick a login from Private or Shared vault. Shared connections can use a private login.</p>
          <input type="search" name="q" placeholder="Search vault by name…" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
            hx-get="/vault/search" hx-trigger="keyup changed delay:200ms" hx-target="#vault-hits-edit" :disabled="credMode !== 'linked'"/>
          <input type="hidden" name="credential_cipher_id" id="credential-cipher-id" value="{{if .Item.CredentialCipherID}}{{.Item.CredentialCipherID}}{{end}}" :disabled="credMode !== 'linked'"/>
          <input type="hidden" name="vault_search" id="linked-vault-name" value="{{.VaultSearch}}" :disabled="credMode !== 'linked'"/>
          {{if .VaultSearch}}<p class="text-xs text-emerald-300" id="linked-vault-label">Linked: {{.VaultSearch}}{{if .CredSource}} · {{.CredSource}}{{end}}</p>{{else}}<p class="text-xs text-zinc-500" id="linked-vault-label">No login linked yet.</p>{{end}}
        </div>
        <div x-show="credMode === 'static'" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
          <input name="username" value="{{.Username}}" placeholder="Username" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="credMode !== 'static' || (typ !== 'rdp' && typ !== 'ssh')"/>
          <input name="password" type="password" placeholder="{{if .HasPassword}}Password saved — leave blank to keep{{else}}Password (optional){{end}}" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="credMode !== 'static' || (typ !== 'rdp' && typ !== 'ssh')"/>
          <textarea name="private_key" placeholder="{{if .HasPrivateKey}}Private key saved — leave blank to keep{{else}}SSH private key (optional){{end}}" rows="3" x-show="typ === 'ssh'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs" :disabled="credMode !== 'static' || typ !== 'ssh'"></textarea>
          <input name="passphrase" type="password" placeholder="{{if .HasPassphrase}}Passphrase saved — leave blank to keep{{else}}Key passphrase (optional){{end}}" x-show="typ === 'ssh'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="credMode !== 'static' || typ !== 'ssh'"/>
        </div>
        <div x-show="credMode === 'search'" class="space-y-2">
          <p class="text-xs text-zinc-500">Look up by name at connect time in the vault and catalog credential entries. <span class="font-mono">#ARCNET_SSH</span> and <span class="font-mono">ARCNET_SSH</span> both match.</p>
          <input name="vault_search" value="{{.VaultSearch}}" placeholder="Vault name (e.g. ARCNET_SSH)" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
            hx-get="/vault/search" hx-trigger="keyup changed delay:200ms" hx-target="#vault-hits-edit" :disabled="credMode !== 'search' || (typ !== 'rdp' && typ !== 'ssh')"/>
        </div>
        <div id="vault-hits-edit" class="max-h-36 overflow-auto border border-zinc-800 rounded-lg" x-show="credMode === 'linked' || credMode === 'search'"></div>
      </div>
      <input name="url" value="{{.URL}}" placeholder="https://…" x-show="typ === 'web'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="vault_url" type="url" value="{{.VaultURL}}" placeholder="Vaultwarden URL" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="email" type="email" value="{{.SyncEmail}}" placeholder="Vaultwarden email" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="notes" value="{{.Notes}}" placeholder="Notes" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <div class="sm:col-span-2 space-y-2" x-show="typ === 'credential'">
        <p class="text-xs uppercase tracking-wider text-zinc-500">Credential</p>
        <p class="text-xs text-zinc-500">Sessions search this name at connect time. RDM import keeps public keys only — paste the private key or password here.</p>
        <select name="cred_kind" x-model="credKind" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="typ !== 'credential'">
          <option value="password" {{if eq .CredKind "password"}}selected{{end}}>Username + password</option>
          <option value="ssh_key" {{if eq .CredKind "ssh_key"}}selected{{end}}>SSH key</option>
        </select>
        <input name="cred_username" value="{{.Username}}" placeholder="Username" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="typ !== 'credential'"/>
        <input name="cred_password" type="password" placeholder="{{if .HasPassword}}Password saved — leave blank to keep{{else}}Password{{end}}" x-show="credKind === 'password'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="typ !== 'credential' || credKind !== 'password'"/>
        <textarea name="cred_public_key" placeholder="SSH public key" rows="2" x-show="credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs" :disabled="typ !== 'credential' || credKind !== 'ssh_key'">{{.PublicKey}}</textarea>
        <textarea name="cred_private_key" placeholder="{{if .HasPrivateKey}}Private key saved — leave blank to keep{{else}}SSH private key{{end}}" rows="3" x-show="credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono text-xs" :disabled="typ !== 'credential' || credKind !== 'ssh_key'"></textarea>
        <input name="cred_passphrase" type="password" placeholder="{{if .HasPassphrase}}Passphrase saved — leave blank to keep{{else}}Key passphrase (optional){{end}}" x-show="credKind === 'ssh_key'" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm" :disabled="typ !== 'credential' || credKind !== 'ssh_key'"/>
      </div>
      <select name="vpn_mode" x-model="vpnMode" x-show="typ !== 'vpn' && typ !== 'sync' && typ !== 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="inherit" {{if eqMode .Item.VPNMode "inherit"}}selected{{end}}>VPN: inherited (parent folder)</option>
        <option value="none" {{if eqMode .Item.VPNMode "none"}}selected{{end}}>VPN: none</option>
        <option value="specific" {{if eqMode .Item.VPNMode "specific"}}selected{{end}}>VPN: this entry…</option>
      </select>
      <div class="sm:col-span-2 space-y-2" x-show="typ === 'vpn' || (vpnMode === 'specific' && typ !== 'sync' && typ !== 'credential')">
        {{template "vpn_fields" .VPN}}
      </div>
      <button class="sm:col-span-2 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Save changes</button>
    </form>
  </div>

  <div class="rounded-xl border border-zinc-800/80 bg-zinc-900/40 overflow-hidden">
    <div class="px-4 py-3 border-b border-zinc-800/80 flex items-center justify-between gap-3">
      <span class="text-xs uppercase tracking-wider text-zinc-500">Audit</span>
      <a href="/audit" class="text-[11px] text-emerald-400 hover:text-emerald-300">Full log</a>
    </div>
    {{if .Audit}}
    <div class="overflow-x-auto">
      <table class="w-full text-sm">
        <thead><tr class="text-left text-zinc-500 border-b border-zinc-800/60">
          <th class="px-4 py-2 font-normal">Time</th>
          <th class="px-2 py-2 font-normal">Who</th>
          <th class="px-2 py-2 font-normal">Action</th>
          <th class="px-2 py-2 font-normal">Details</th>
        </tr></thead>
        <tbody>
        {{range .Audit}}
          <tr class="border-b border-zinc-900/80 align-top">
            <td class="px-4 py-2 whitespace-nowrap text-zinc-400 text-xs">{{.Time}}</td>
            <td class="px-2 py-2 text-zinc-300">{{.Actor}}</td>
            <td class="px-2 py-2 text-zinc-200">{{.Action}}</td>
            <td class="px-2 py-2 text-zinc-500 text-xs">{{.Details}}</td>
          </tr>
        {{end}}
        </tbody>
      </table>
    </div>
    {{else}}
    <p class="px-4 py-6 text-sm text-zinc-500">No audit events for this entry yet.</p>
    {{end}}
  </div>
  {{if .PromptOpen}}<div id="connect-cred-boot" class="hidden" data-open="1" data-item="{{.Item.ID}}" data-host="{{.Host}}" data-kind="{{.Item.Type}}"></div>{{end}}
</div>{{end}}

{{define "audit"}}<div class="space-y-4">
<p class="text-sm text-zinc-500">Who connected where, when, and from which device. Secrets are never stored in this log.</p>
<div class="flex gap-2"><a href="/audit/export.csv" class="text-sm text-emerald-400">Export CSV</a>
<a href="/audit/export.json" class="text-sm text-emerald-400">Export JSON</a></div>
<table class="w-full text-sm"><thead><tr class="text-left text-zinc-500 border-b border-zinc-800">
<th class="py-2">Time</th><th>Who</th><th>Action</th><th>Where</th><th>Details</th><th>Device</th></tr></thead><tbody>
{{range .Events}}<tr class="border-b border-zinc-900 align-top">
<td class="py-2 whitespace-nowrap text-zinc-400">{{.Time}}</td>
<td>{{.Actor}}</td><td>{{.Action}}</td><td>{{.Target}}</td>
<td class="text-zinc-400 text-xs">{{.Details}}</td>
<td class="font-mono text-xs text-zinc-500">{{.Device}}</td>
</tr>{{end}}
</tbody></table></div>{{end}}

{{define "palette"}}{{range .Results}}
<a href="{{.Href}}" class="block px-4 py-2 hover:bg-zinc-800 text-sm"><span class="text-zinc-500 uppercase text-xs mr-2">{{.Kind}}</span>{{.Label}}</a>
{{else}}<p class="px-4 py-3 text-zinc-500 text-sm">No results</p>{{end}}{{end}}

{{define "totp"}}<div class="max-w-md mx-auto p-8 space-y-4"><h1 class="text-xl">Enable TOTP</h1>
<p class="text-sm text-zinc-400">Secret: <code>{{.Secret}}</code></p>
<p class="text-xs break-all">{{.URI}}</p>
<form method="POST" action="/settings/totp/enable"><input name="code" placeholder="6-digit code" class="px-2 py-1 border rounded"/>
<button class="ml-2 px-3 py-1 bg-emerald-600 rounded">Enable</button></form></div>{{end}}

{{define "vault_search"}}{{range .Hits}}
<button type="button" class="block w-full text-left px-4 py-2 hover:bg-zinc-800 text-sm" data-id="{{.ID}}" data-name="{{.Name}}" data-source="{{.Source}}" onclick="applyVaultHit(this)">
  <span class="font-medium">{{.Name}}</span>
  {{if .Username}}<span class="text-zinc-500 text-xs">{{.Username}}</span>{{else if eq .Kind "ssh_key"}}<span class="text-zinc-500 text-xs">SSH key</span>{{end}}
  {{if .Source}}<span class="text-[10px] uppercase tracking-wide text-zinc-600 ml-1">{{.Source}}</span>{{end}}
</button>
{{else}}{{if not .Unlocked}}<p class="px-4 py-2 text-zinc-500 text-sm">No catalog credential matches. Unlock the vault to also search Private and Shared (local snapshot — no server required).</p>
{{else}}<p class="px-4 py-2 text-zinc-500 text-sm">No matches in the catalog or in Private/Shared vault.</p>{{end}}{{end}}{{end}}

{{define "vault_page"}}<div class="max-w-2xl space-y-5" x-data="{ bwSync: false }">
  <div class="flex items-start justify-between gap-4">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">{{if .Shared}}Organization · shared{{else}}Personal · private{{end}}</p>
      {{if .Shared}}
      <p class="text-sm text-zinc-400">Organization logins only (Vaultwarden org ciphers). Not mixed with your private vault.</p>
      {{else}}
      <p class="text-sm text-zinc-400">Your personal logins. Pull from Vaultwarden with Bitwarden Sync, then Remotely keeps an encrypted copy on the connection server.</p>
      {{end}}
    </div>
    <div class="flex gap-1 shrink-0 p-0.5 rounded-lg bg-zinc-900 border border-zinc-800">
      <a href="/vault/shared" class="text-xs px-3 py-1.5 rounded-md {{if .Shared}}bg-emerald-600/90 text-white{{else}}text-zinc-400 hover:text-zinc-200{{end}}">Shared</a>
      <a href="/vault/logins" class="text-xs px-3 py-1.5 rounded-md {{if not .Shared}}bg-emerald-600/90 text-white{{else}}text-zinc-400 hover:text-zinc-200{{end}}">Private</a>
    </div>
  </div>
{{if .HasSnapshot}}<p class="text-xs text-zinc-500">Encrypted snapshot{{if .SnapshotAt}} · {{.SnapshotAt}}{{end}}</p>{{end}}
{{if .Error}}<p class="text-red-400 text-sm whitespace-pre-wrap bg-red-950/30 border border-red-900/50 rounded-lg px-3 py-2">{{.Error}}</p>{{end}}
{{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}
{{if .Unlocked}}
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div class="flex items-center gap-2 text-sm">
      <span class="inline-flex h-2 w-2 rounded-full bg-emerald-400"></span>
      <span class="text-emerald-400">Unlocked</span>
      <span class="text-zinc-500">· {{.Email}}{{if .URL}} · {{.URL}}{{end}}</span>
    </div>
    {{if not .Shared}}
    <button type="button" @click="bwSync = !bwSync" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">Bitwarden Sync</button>
    {{end}}
  </div>
  {{if not .Shared}}
  <div x-show="bwSync" x-cloak class="space-y-3 p-4 rounded-xl bg-zinc-900/70 border border-zinc-800">
    <div>
      <p class="text-sm font-medium text-zinc-200">Bitwarden Sync</p>
      <p class="text-xs text-zinc-500 mt-1">Sign in to Vaultwarden, pull personal + org logins, and store the encrypted snapshot on the connection server.</p>
    </div>
    <form method="POST" action="/vault/bitwarden-sync" class="space-y-2">
      <input name="url" type="url" value="{{.URL}}" placeholder="https://vault.example.com" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="email" type="email" value="{{.Email}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="password" type="password" placeholder="Vaultwarden master password" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <button class="w-full py-2.5 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Sync from Vaultwarden</button>
    </form>
  </div>
  {{end}}
  <form method="GET" action="{{if .Shared}}/vault/shared{{else}}/vault/logins{{end}}" class="flex gap-2">
    <input name="q" value="" placeholder="{{if .Shared}}Filter shared logins…{{else}}Filter private logins…{{end}}" class="flex-1 px-3 py-2 bg-zinc-900 border border-zinc-700/80 rounded-lg focus:outline-none focus:ring-1 focus:ring-emerald-500/40"/>
    <button class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm">Search</button>
  </form>
  <ul class="divide-y divide-zinc-800/80 border border-zinc-800/80 rounded-xl overflow-hidden bg-zinc-900/40">
  {{range .Hits}}
    <li class="px-4 py-3 text-sm flex items-center justify-between gap-3 hover:bg-zinc-800/40">
      <div class="min-w-0">
        <div class="font-medium truncate">{{.Name}}</div>
        <div class="text-zinc-500 text-xs truncate">{{.Username}}</div>
      </div>
      <span class="text-[10px] uppercase tracking-wide text-zinc-600 shrink-0">{{if $.Shared}}shared{{else}}private{{end}}</span>
    </li>
  {{else}}
    <li class="px-4 py-8 text-center text-sm text-zinc-500">
      {{if .Shared}}No shared (organization) logins in the synced vault.{{else}}No private logins yet.{{end}}
      {{if not .Shared}}<span class="block text-xs mt-1 text-zinc-600">Use <strong class="text-zinc-400">Bitwarden Sync</strong> above to pull from Vaultwarden.</span>{{end}}
    </li>
  {{end}}
  </ul>
{{else}}
{{if .SessionUnlocked}}
<div class="space-y-3 p-4 rounded-xl bg-zinc-900/70 border border-zinc-800">
  <p class="text-sm text-zinc-300">Datasource is unlocked, but no decryptable vault snapshot is loaded yet.</p>
  {{if .HasSnapshot}}
  <p class="text-xs text-zinc-500">A snapshot exists but could not be unlocked with the session password. Use Bitwarden Sync if your Vaultwarden master password differs.</p>
  {{else}}
  <p class="text-xs text-zinc-500">Pull from Vaultwarden once (or add a Bitwarden Sync entry in a catalog folder and run it).</p>
  {{end}}
</div>
{{if not .Shared}}
<div class="space-y-3 p-4 rounded-xl bg-zinc-900/70 border border-zinc-800">
  <div>
    <p class="text-sm font-medium text-zinc-200">Bitwarden Sync</p>
    <p class="text-xs text-zinc-500 mt-1">Enter Vaultwarden credentials to unlock and sync. Remotely stores only the encrypted snapshot on the connection server.</p>
  </div>
  <form method="POST" action="/vault/bitwarden-sync" class="space-y-2">
    <input name="url" type="url" value="{{.URL}}" placeholder="https://vault.example.com" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
    <input name="email" type="email" value="{{.Email}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
    <input name="password" type="password" placeholder="Vaultwarden master password" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
    <button class="w-full py-2.5 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Sync from Vaultwarden</button>
  </form>
</div>
{{end}}
{{else}}
<div class="space-y-3 p-5 rounded-xl bg-amber-950/30 border border-amber-900/50">
  <p class="text-sm text-amber-100">Datasource is locked.</p>
  <p class="text-xs text-amber-200/80">Enter the connection-server password under Datasources to unlock the catalog, Shared vault, and Private vault for this session.</p>
  <a href="/settings#datasource" class="inline-block text-sm px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white">Unlock datasource</a>
</div>
{{end}}
{{end}}
</div>{{end}}`))

func renderTpl(name string, data interface{}) Component {
	var buf bytes.Buffer
	if err := baseTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		return stringComponent("<!-- template error: " + template.HTMLEscapeString(err.Error()) + " -->")
	}
	return stringComponent(buf.String())
}

func RenderToString(c Component) string {
	var buf strings.Builder
	_ = c.Render(context.Background(), &buf)
	return buf.String()
}
