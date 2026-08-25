package templates

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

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
		connectNote = `<p class="text-xs text-zinc-500 mt-2">VPN, RDP and SSH start on your computer via the Remotely desktop app. Opening the server in a browser cannot bring up a tunnel.</p>`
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
		"ActiveVPN":        data.Capabilities.ActiveVPN,
		"Datasources":      data.Datasources,
		"ActiveDatasource": data.ActiveDatasource,
		"Tree":             data.Tree,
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
	Items  []models.Datasource
	Error  string
	Notice string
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

type FolderPage struct {
	Folder       *models.Folder
	Nav          []FolderNav
	Children     []models.Folder
	ChildCards   []FolderChildCard
	Items        []ItemRow
	VPNItems     []models.Item
	Caps         models.Capabilities
	EffectiveVPN string
	ShowImport   bool
	FolderCount  int
	ItemCount    int
}

type ItemPage struct {
	Item         *models.Item
	Caps         models.Capabilities
	DeepLink     string
	VPNItems     []models.Item
	EffectiveVPN string
	VPNLabel     string
	Host         string
	Port         int
	Username     string
	URL          string
	Provider     string
	ConfigName   string
	VaultSearch  string
	VaultURL     string
	SyncEmail    string
	Notes        string
	Error        string
	Notice       string
	Edit         bool
	Audit        []AuditRow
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
  <title>{{.Title}} · Remotely</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://unpkg.com/htmx.org@2.0.4"></script>
  <script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
  <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/css/xterm.min.css"/>
  <script src="https://cdn.jsdelivr.net/npm/@xterm/xterm@5.5.0/lib/xterm.min.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/@xterm/addon-fit@0.10.0/lib/addon-fit.min.js"></script>
  <link rel="stylesheet" href="/static/app.css"/>
  <style>[x-cloak]{display:none !important}</style>
</head>
<body class="bg-zinc-950 text-zinc-100 h-screen overflow-hidden" data-nav="{{.ActiveNav}}" x-data="{ paletteOpen: false }" @keydown.window.ctrl.k.prevent="paletteOpen = true">
{{.OfflineBanner}}
<script type="application/json" id="catalog-tree-data">{{.TreeJSON}}</script>
<div class="flex h-full min-h-0">
  <aside class="sidebar w-[17.5rem] bg-zinc-900/95 border-r border-zinc-800/80 flex flex-col h-full min-h-0 shrink-0"
    x-data="catalogSidebar(parseCatalogTree())">
    <div class="px-3 pt-3 pb-3 border-b border-zinc-800/80 space-y-2.5 shrink-0">
      <div class="flex items-center justify-between gap-2">
        <span class="text-emerald-400 font-semibold text-sm tracking-tight">Remotely</span>
        <button type="button" @click="paletteOpen=true" class="p-1.5 rounded-md text-zinc-400 hover:text-zinc-100 hover:bg-zinc-800/80" title="Command palette (Ctrl+K)">{{icon "search"}}</button>
      </div>
      {{if .Desktop}}
      {{if .Datasources}}
      <form method="POST" action="/datasources/activate">
        <select name="id" onchange="this.form.submit()" class="w-full text-sm px-2.5 py-1.5 bg-zinc-950/80 border border-zinc-700/80 rounded-lg text-zinc-200 focus:outline-none focus:ring-1 focus:ring-emerald-500/50">
          {{range .Datasources}}<option value="{{.ID}}" {{if .Active}}selected{{end}}>{{.Name}}</option>{{end}}
        </select>
      </form>
      {{end}}
      <a href="/datasources" class="block text-[11px] text-zinc-500 hover:text-emerald-400 transition-colors">Manage datasources…</a>
      {{if not .SessionUnlocked}}
      <a href="/datasources" class="block text-[11px] px-2 py-1.5 rounded-md bg-amber-950/50 border border-amber-800/60 text-amber-200 hover:bg-amber-900/40">Datasource locked — enter password to unlock</a>
      {{end}}
      {{else}}<p class="text-[11px] text-zinc-500">Server catalog</p>{{end}}
      <div class="relative">
        <span class="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-zinc-500">{{icon "search"}}</span>
        <input type="search" x-model="q" placeholder="Filter folders &amp; connections…"
          class="w-full text-sm pl-8 pr-2.5 py-1.5 bg-zinc-950/80 border border-zinc-700/80 rounded-lg placeholder:text-zinc-600 focus:outline-none focus:ring-1 focus:ring-emerald-500/40"/>
      </div>
    </div>
    <div class="flex-1 overflow-y-auto min-h-0 py-1.5 text-sm sidebar-scroll">
      <template x-if="flat.length === 0">
        <p class="px-3 py-3 text-xs text-zinc-500">
          {{if .Desktop}}No connections yet — open <a class="text-emerald-400 underline" href="/datasources">Datasources</a>, connect, then Sync.{{else}}No connections yet — import a connection export or create folders.{{end}}
        </p>
      </template>
      <template x-for="row in flat" :key="row.id + '-' + row.depth">
        <div class="px-1">
          <div class="flex items-center gap-0.5 rounded-md group"
            :class="row.active ? 'bg-emerald-500/15 text-emerald-300' : 'text-zinc-300 hover:bg-zinc-800/70'"
            :style="'padding-left:' + (0.35 + row.depth * 0.7) + 'rem'">
            <button type="button" class="shrink-0 w-5 h-5 flex items-center justify-center rounded text-zinc-500 hover:text-zinc-200"
              x-show="row.kind === 'folder'" @click.stop="toggle(row.id)" :aria-label="isOpen(row.id) ? 'Collapse' : 'Expand'">
              <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" class="w-3.5 h-3.5 transition-transform" :class="isOpen(row.id) ? 'rotate-90' : ''"><path d="m9 18 6-6-6-6"/></svg>
            </button>
            <span class="shrink-0 w-5 h-5" x-show="row.kind !== 'folder'"></span>
            <a :href="row.href" class="flex items-center gap-2 min-w-0 flex-1 py-1 pr-2 truncate"
              @click="onRowClick($event, row)">
              <span class="shrink-0 opacity-80" x-html="iconSvg(row.icon)"></span>
              <span class="truncate" x-text="row.name"></span>
            </a>
          </div>
        </div>
      </template>
    </div>
    <div class="shrink-0 sticky bottom-0 border-t border-zinc-800/80 bg-zinc-900/95 p-2 flex items-center justify-around z-10 backdrop-blur">
      {{if .VaultUnlock}}
      <a href="/vault/shared" class="nav-vault-shared flex flex-col items-center gap-0.5 px-3 py-1.5 rounded-lg text-zinc-400 hover:bg-zinc-800/80" title="Shared vault">
        {{iconLg "users"}}<span class="text-[10px]">Shared</span>
      </a>
      <a href="/vault" class="nav-vault flex flex-col items-center gap-0.5 px-3 py-1.5 rounded-lg text-zinc-400 hover:bg-zinc-800/80" title="Private vault">
        {{if .VaultUnlocked}}{{iconLg "unlock"}}{{else}}{{iconLg "lock"}}{{end}}<span class="text-[10px]">Private</span>
      </a>
      {{else}}
      <span class="flex flex-col items-center gap-0.5 px-3 py-1.5 text-zinc-600" title="Vault unlock on desktop">{{iconLg "users"}}<span class="text-[10px]">Shared</span></span>
      <span class="flex flex-col items-center gap-0.5 px-3 py-1.5 text-zinc-600" title="Vault unlock on desktop">{{iconLg "lock"}}<span class="text-[10px]">Private</span></span>
      {{end}}
    </div>
  </aside>
  <main class="flex-1 flex flex-col min-w-0 min-h-0 bg-gradient-to-br from-zinc-950 via-zinc-950 to-zinc-900">
    <header class="h-12 shrink-0 border-b border-zinc-800/80 flex items-center justify-between px-5 bg-zinc-950/40 backdrop-blur">
      <h1 class="text-sm font-medium tracking-wide text-zinc-100">{{.Title}}</h1>
      <div class="flex items-center gap-3">
        {{if .ActiveVPN}}
        <form method="POST" action="/vpn/disconnect" class="flex items-center gap-2">
          <span class="text-xs text-amber-300">VPN {{.ActiveVPN}}</span>
          <button class="text-xs px-2 py-1 bg-zinc-800 hover:bg-zinc-700 rounded-md border border-zinc-600">Disconnect VPN</button>
        </form>
        {{end}}
        <a href="/audit" class="text-xs text-zinc-500 hover:text-zinc-300 {{if eq .ActiveNav "audit"}}text-emerald-400{{end}}">Audit</a>
        <span class="text-xs text-zinc-500 truncate max-w-[12rem]">{{.UserEmail}}</span>
      </div>
    </header>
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
<div x-show="paletteOpen" x-cloak class="fixed inset-0 bg-black/60 flex items-start justify-center pt-24 z-50" @click.self="paletteOpen=false">
  <div class="bg-zinc-900 border border-zinc-700 rounded-lg w-full max-w-lg shadow-xl">
    <input type="search" name="q" placeholder="Search folders and items…" class="w-full bg-transparent px-4 py-3 outline-none border-b border-zinc-800"
      hx-get="/api/search" hx-trigger="keyup changed delay:200ms" hx-target="#palette-results"/>
    <div id="palette-results" class="max-h-64 overflow-auto"></div>
  </div>
</div>
<script>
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
          open[n.id] = ancestors.length === 0;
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
    get flat() {
      var qq = (this.q || '').trim().toLowerCase();
      return flatten(this.tree, this.open, qq, 0, []);
    },
    isOpen: function(id) {
      if ((this.q || '').trim()) return true;
      return !!this.open[id];
    },
    toggle: function(id) {
      if ((this.q || '').trim()) return;
      this.open[id] = !this.open[id];
    },
    iconSvg: function(name) {
      var path = icons[name] || icons.file;
      return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="w-4 h-4">' + path + '</svg>';
    },
    onRowClick: function(ev, row) {
      if (row.kind !== 'ssh') return;
      ev.preventDefault();
      if (window.htmx) {
        window.htmx.ajax('POST', '/items/' + row.id + '/connect', {swap: 'none'});
      }
    }
  };
}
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
  function openSession(info){
    if (!info || !info.id) return;
    showError('');
    if (tabs[info.id]) { showDock(true); activate(info.id); return; }
    if (typeof Terminal === 'undefined') { showError('xterm failed to load'); return; }
    showDock(true);
    var tab = document.createElement('button');
    tab.type = 'button';
    tab.className = 'flex items-center gap-2 px-3 py-1 rounded bg-zinc-800 hover:bg-zinc-700';
    tab.innerHTML = '<span></span><span class="text-zinc-500 hover:text-red-400" data-close="1">×</span>';
    tab.firstChild.textContent = info.title || 'SSH';
    tab.addEventListener('click', function(ev){
      if (ev.target && ev.target.getAttribute('data-close')) { ev.stopPropagation(); closeTab(info.id); return; }
      activate(info.id);
    });
    $('session-tabs').appendChild(tab);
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
    tabs[info.id] = {term:term, ws:ws, pane:pane, tab:tab, fit:fitAddon};
    activate(info.id);
    setTimeout(function(){ fit(tabs[info.id]); term.focus(); }, 50);
  }
  document.body.addEventListener('sshSession', function(ev){
    var d = ev.detail;
    if (d && d.id) openSession(d);
  });
  document.body.addEventListener('sessionError', function(ev){
    showDock(true); showError(typeof ev.detail === 'string' ? ev.detail : (ev.detail && ev.detail.value) || 'connect failed');
  });
  window.addEventListener('resize', function(){ if (tabs[active]) fit(tabs[active]); });
  var params = new URLSearchParams(location.search);
  if (params.get('session')) {
    openSession({id: params.get('session'), title: params.get('title') || 'SSH'});
  }
})();
</script>
</body></html>{{end}}

{{define "login"}}<!DOCTYPE html>
<html lang="en" class="dark"><head><meta charset="UTF-8"/><title>Login · Remotely</title>
<script src="https://cdn.tailwindcss.com"></script></head>
<body class="bg-zinc-950 text-zinc-100 min-h-screen flex items-center justify-center">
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
<script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script></head>
<body class="bg-zinc-950 text-zinc-100 min-h-screen flex items-start justify-center py-16 px-4">
<div class="w-full max-w-2xl">{{template "datasources_body" .}}</div>
</body></html>{{end}}

{{define "datasources_body"}}<div class="space-y-6">
  <div>
    <h2 class="text-lg font-semibold">Datasources</h2>
    <p class="text-sm text-zinc-500 mt-1">Enter the connection-server password once to unlock the catalog, Shared vault, and Private vault for this session.</p>
  </div>
  {{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded px-3 py-2">{{.Error}}</p>{{end}}
  {{if .Notice}}<p class="text-emerald-400 text-sm">{{.Notice}}</p>{{end}}
  <form method="POST" action="/datasources" class="space-y-3 bg-zinc-900 p-6 rounded-lg border border-zinc-800">
    <h3 class="text-sm font-medium">New connection server</h3>
    <input name="name" placeholder="Name (e.g. RHW)" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
    <input name="server_url" type="url" placeholder="http://127.0.0.1:8080" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
    <input name="email" type="email" placeholder="admin@localhost" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
    <input name="vault_url" type="url" placeholder="Vaultwarden URL (optional)" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
    <button class="w-full py-2 bg-zinc-700 hover:bg-zinc-600 rounded font-medium">Save datasource</button>
  </form>
  <ul class="space-y-4">{{range .Items}}
    <li class="relative bg-zinc-900 border border-zinc-800 rounded-lg p-5 space-y-3" x-data="{ menu: false, edit: false, unlock: {{if not .Unlocked}}true{{else}}false{{end}} }" @click.away="menu=false" @contextmenu.prevent="menu=true">
      <div class="flex items-start justify-between gap-3">
        <div>
          <p class="font-medium">{{.Name}}
            {{if .Active}} <span class="text-emerald-400 text-xs">active</span>{{end}}
            {{if .Unlocked}} <span class="text-emerald-400 text-xs">unlocked</span>{{else}} <span class="text-amber-300 text-xs">locked</span>{{end}}
          </p>
          <p class="text-xs text-zinc-500">{{.ServerURL}} · {{.Email}}</p>
          <p class="text-xs text-zinc-600 mt-1">Last sync: {{if .LastSync}}{{.LastSync.Format "2006-01-02 15:04"}}{{else}}never{{end}}{{if .HasCatalog}} · offline catalog ready{{end}}</p>
        </div>
        <button type="button" class="text-xs text-zinc-500" @click="menu=!menu">⋯</button>
      </div>
      <div x-show="menu" x-cloak class="absolute right-4 top-12 z-20 w-48 bg-zinc-950 border border-zinc-700 rounded shadow-xl text-sm py-1">
        <button type="button" class="block w-full text-left px-3 py-2 hover:bg-zinc-800" @click="unlock=true; edit=false; menu=false">{{if .Unlocked}}Re-unlock…{{else}}Unlock…{{end}}</button>
        <form method="POST" action="/datasources/{{.ID}}/sync"><button class="block w-full text-left px-3 py-2 hover:bg-zinc-800">Sync now</button></form>
        <button type="button" class="block w-full text-left px-3 py-2 hover:bg-zinc-800" @click="edit=true; unlock=false; menu=false">Edit</button>
        <form method="POST" action="/datasources/{{.ID}}/delete" onsubmit="return confirm('Remove this datasource?')"><button class="block w-full text-left px-3 py-2 hover:bg-zinc-800 text-red-400">Delete</button></form>
      </div>
      <form x-show="edit" method="POST" action="/datasources" class="space-y-2 border-t border-zinc-800 pt-3">
        <input type="hidden" name="id" value="{{.ID}}"/>
        <input name="name" value="{{.Name}}" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
        <input name="server_url" type="url" value="{{.ServerURL}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
        <input name="email" type="email" value="{{.Email}}" required class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
        <input name="vault_url" type="url" value="{{.VaultURL}}" placeholder="Vaultwarden URL" class="w-full px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
        <button class="py-2 px-3 bg-zinc-700 rounded text-sm">Save</button>
      </form>
      <form x-show="unlock" x-cloak method="POST" action="/datasources/{{.ID}}/connect" class="space-y-3 border-t border-zinc-800 pt-3">
        <p class="text-xs text-zinc-500">Unlocks catalog + Shared/Private vault until you quit. Optional: <code class="text-zinc-400">REMOTELY_LOCK_MINUTES=30</code>.</p>
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-2">
          <input name="password" type="password" placeholder="Datasource password" required class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
          <input name="totp" placeholder="TOTP (optional)" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded"/>
        </div>
        <div class="flex gap-2">
          <button class="flex-1 py-2 bg-emerald-600 hover:bg-emerald-500 rounded font-medium">Unlock</button>
          <button name="offline" value="1" class="px-4 py-2 bg-zinc-700 rounded">Offline</button>
        </div>
      </form>
    </li>
  {{else}}<li class="text-sm text-zinc-500">No datasources yet - add a connection server above.</li>{{end}}</ul>
</div>{{end}}

{{define "dashboard"}}<div class="space-y-6">
{{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
<form method="POST" action="/import/rdm" enctype="multipart/form-data" class="max-w-md space-y-3 p-4 bg-zinc-900 rounded border border-zinc-800">
  <h3 class="text-sm font-medium">Import Remote Desktop Manager</h3>
  <p class="text-xs text-zinc-500">JSON-Export (File → Export) wird unter Connections als Ordnerbaum angelegt und auf den aktiven Server synchronisiert. Verschlüsselte Passwörter/Keys aus dem Export werden nicht übernommen.</p>
  <input type="file" name="file" accept="application/json,.json" required class="block w-full text-sm text-zinc-300"/>
  <button class="w-full py-2 bg-emerald-700 hover:bg-emerald-600 rounded text-sm">Import JSON</button>
</form>
</div>{{end}}

{{define "import_result"}}<div class="max-w-xl space-y-4">
<h2 class="text-xl">Import finished</h2>
<p class="text-sm text-zinc-400">Created {{.CreatedFolders}} folders / {{.CreatedItems}} items. Updated {{.UpdatedFolders}} folders / {{.UpdatedItems}} items.</p>
<ul class="text-sm grid grid-cols-2 gap-1 text-zinc-300">
  <li>Folders: {{.Folders}}</li><li>RDP: {{.RDP}}</li>
  <li>SSH: {{.SSH}}</li><li>Web: {{.Web}}</li>
  <li>VPN: {{.VPN}}</li><li>Credentials: {{.Credentials}}</li>
  <li>Sync: {{.Sync}}</li><li>Skipped: {{.Skipped}}</li>
</ul>
{{if .Warnings}}<div class="text-xs text-amber-300 space-y-1 max-h-48 overflow-auto">{{range .Warnings}}<p>{{.}}</p>{{end}}</div>{{end}}
<a href="/" class="inline-block px-4 py-2 bg-emerald-700 rounded text-sm">Open Connections</a>
</div>{{end}}

{{define "folder"}}<div class="space-y-6" x-data="{ typ: 'rdp', vpnMode: 'inherit', folderVpn: '{{if .Folder.VPNMode}}{{.Folder.VPNMode}}{{else}}inherit{{end}}', panel: '' }">
  <div class="flex flex-wrap items-end justify-between gap-4">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">Folder</p>
      <h2 class="text-2xl font-semibold tracking-tight text-zinc-50">{{.Folder.Name}}</h2>
      <div class="mt-2 flex flex-wrap items-center gap-2 text-xs text-zinc-400">
        <span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">{{.FolderCount}} folders</span>
        <span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">{{.ItemCount}} entries</span>
        {{if .EffectiveVPN}}<span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-emerald-950/50 border border-emerald-900/60 text-emerald-300">VPN {{.EffectiveVPN}}</span>{{else}}<span class="inline-flex items-center gap-1.5 px-2 py-1 rounded-md bg-zinc-900 border border-zinc-800">VPN inherit</span>{{end}}
      </div>
    </div>
    <div class="flex flex-wrap gap-2">
      <button type="button" @click="panel = panel === 'add' ? '' : 'add'" class="text-xs px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white">Add entry</button>
      <button type="button" @click="panel = panel === 'folder' ? '' : 'folder'" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">Add folder</button>
      <button type="button" @click="panel = panel === 'vpn' ? '' : 'vpn'" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">VPN</button>
      {{if .ShowImport}}<button type="button" @click="panel = panel === 'import' ? '' : 'import'" class="text-xs px-3 py-1.5 rounded-lg bg-zinc-800 hover:bg-zinc-700 border border-zinc-700">Import</button>{{end}}
    </div>
  </div>

  <div x-show="panel === 'vpn'" x-cloak class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800 space-y-3">
    <p class="text-xs text-zinc-500">Folder VPN policy (inherited by entries unless overridden).</p>
    <form method="POST" action="/folders/{{.Folder.ID}}" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
      <input type="hidden" name="row_version" value="{{.Folder.RowVersion}}"/>
      <input name="name" value="{{.Folder.Name}}" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="vpn_mode" x-model="folderVpn" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="inherit" {{if eqMode .Folder.VPNMode "inherit"}}selected{{end}}>Inherited (parent folder)</option>
        <option value="none" {{if eqMode .Folder.VPNMode "none"}}selected{{end}}>No VPN</option>
        <option value="specific" {{if eqMode .Folder.VPNMode "specific"}}selected{{end}}>This VPN…</option>
      </select>
      <select name="vpn_item_id" x-show="folderVpn === 'specific'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="">Select VPN</option>
        {{range .VPNItems}}<option value="{{.ID}}" {{if eq .ID (deref $.Folder.VPNItemID)}}selected{{end}}>{{.Name}}</option>{{end}}
      </select>
      <button class="sm:col-span-2 py-2 bg-zinc-700 hover:bg-zinc-600 rounded-lg text-sm">Save</button>
    </form>
  </div>

  <div x-show="panel === 'add'" x-cloak class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800 space-y-3">
    <p class="text-xs text-zinc-500">Choose an entry type. Bitwarden Sync lives in this folder as the source for Private vault pulls.</p>
    <form method="POST" action="/items" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
      <input type="hidden" name="org_id" value="{{.Folder.OrgID}}"/>
      <input type="hidden" name="folder_id" value="{{.Folder.ID}}"/>
      <input name="name" placeholder="Name" required class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="type" x-model="typ" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="rdp">RDP</option>
        <option value="ssh">SSH</option>
        <option value="web">Web</option>
        <option value="vpn">VPN</option>
        <option value="credential">Credential</option>
        <option value="sync">Bitwarden Sync</option>
      </select>
      <input name="host" placeholder="Host" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="port" placeholder="Port" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="username" placeholder="Username" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="url" placeholder="https://…" x-show="typ === 'web'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="provider" x-show="typ === 'vpn'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="wireguard">WireGuard</option>
        <option value="openvpn">OpenVPN</option>
      </select>
      <input name="config_name" placeholder="VPN config path / name" x-show="typ === 'vpn'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="vault_url" type="url" placeholder="Vaultwarden URL" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="email" type="email" placeholder="Vaultwarden email" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="notes" placeholder="Notes (optional)" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <textarea name="settings_json" rows="3" placeholder='{"notes":"optional"}' x-show="typ === 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm font-mono"></textarea>
      <select name="vpn_mode" x-model="vpnMode" x-show="typ !== 'vpn' && typ !== 'sync' && typ !== 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="inherit">VPN: inherited</option>
        <option value="none">VPN: none</option>
        <option value="specific">VPN: this entry…</option>
      </select>
      <select name="vpn_item_id" x-show="typ !== 'vpn' && typ !== 'sync' && typ !== 'credential' && vpnMode === 'specific'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="">Select VPN</option>
        {{range .VPNItems}}<option value="{{.ID}}">{{.Name}}</option>{{end}}
      </select>
      <input name="vault_search" placeholder="Vault search (e.g. #ARCNET_SSH)" x-show="typ !== 'sync' && typ !== 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
        hx-get="/vault/search" hx-trigger="keyup changed delay:200ms" hx-target="#vault-hits-create" hx-include="this"/>
      <div id="vault-hits-create" class="sm:col-span-2 max-h-32 overflow-auto border border-zinc-800 rounded-lg" x-show="typ !== 'sync' && typ !== 'credential'"></div>
      <input type="hidden" name="credential_cipher_id" value=""/>
      <button class="sm:col-span-2 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Create entry</button>
    </form>
  </div>

  <div x-show="panel === 'folder'" x-cloak class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800">
    <form method="POST" action="/folders" class="flex flex-col sm:flex-row gap-2">
      <input type="hidden" name="org_id" value="{{.Folder.OrgID}}"/>
      <input type="hidden" name="parent_id" value="{{.Folder.ID}}"/>
      <input name="name" placeholder="Subfolder name" required class="flex-1 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <button class="px-4 py-2 bg-zinc-700 hover:bg-zinc-600 rounded-lg text-sm">Create folder</button>
    </form>
  </div>

  {{if .ShowImport}}
  <div x-show="panel === 'import'" x-cloak class="p-4 rounded-xl bg-zinc-900/70 border border-zinc-800 space-y-3">
    <p class="text-xs text-zinc-500">Import a connection JSON export into this root folder.</p>
    <form method="POST" action="/import/rdm" enctype="multipart/form-data" class="space-y-3">
      <input type="file" name="file" accept="application/json,.json" required class="block w-full text-sm text-zinc-300"/>
      <button class="w-full py-2 bg-emerald-700 hover:bg-emerald-600 rounded-lg text-sm">Import JSON</button>
    </form>
  </div>
  {{end}}

  {{if or .ChildCards .Items}}
  <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
    {{range .ChildCards}}
    <a href="/folders/{{.ID}}" class="group rounded-xl border border-zinc-800/80 bg-zinc-900/50 hover:border-emerald-700/50 hover:bg-zinc-900 p-4 transition-colors">
      <div class="flex items-start gap-3">
        <span class="mt-0.5 text-zinc-400 group-hover:text-emerald-400">{{iconLg .IconRef}}</span>
        <div class="min-w-0 flex-1">
          <p class="font-medium text-zinc-100 truncate">{{.Name}}</p>
          <p class="text-xs text-zinc-500 mt-1">{{.SubfolderCount}} folders · {{.ItemCount}} entries</p>
        </div>
      </div>
    </a>
    {{end}}
    {{range .Items}}
    <a href="/items/{{.Item.ID}}" class="group rounded-xl border border-zinc-800/80 bg-zinc-900/50 hover:border-emerald-700/50 hover:bg-zinc-900 p-4 transition-colors">
      <div class="flex items-start gap-3">
        <span class="mt-0.5 text-zinc-400 group-hover:text-emerald-400">{{iconLg (typeIcon .Item.Type)}}</span>
        <div class="min-w-0 flex-1">
          <div class="flex items-center justify-between gap-2">
            <p class="font-medium text-zinc-100 truncate">{{.Item.Name}}</p>
            <span class="text-[10px] uppercase tracking-wide text-zinc-600 shrink-0">{{.Item.Type}}</span>
          </div>
          {{if .Host}}<p class="text-xs text-zinc-500 mt-1 truncate">{{.Host}}{{if .Port}}:{{.Port}}{{end}}</p>{{else}}<p class="text-xs text-zinc-600 mt-1">{{.VPNLabel}}</p>{{end}}
        </div>
      </div>
    </a>
    {{end}}
  </div>
  {{else}}
  <div class="rounded-xl border border-dashed border-zinc-800 px-6 py-12 text-center">
    <p class="text-sm text-zinc-400">This folder is empty.</p>
    <p class="text-xs text-zinc-600 mt-1">Add an entry or subfolder to get started.</p>
  </div>
  {{end}}
</div>{{end}}

{{define "item"}}<div class="max-w-3xl space-y-6" x-data="{ typ: '{{.Item.Type}}', vpnMode: '{{if .Item.VPNMode}}{{.Item.VPNMode}}{{else}}inherit{{end}}', edit: {{if .Edit}}true{{else}}false{{end}}, runSync: false }">
  <div class="flex flex-wrap items-start justify-between gap-4">
    <div>
      <p class="text-[11px] uppercase tracking-wider text-zinc-500 mb-1">{{if eqType .Item.Type "sync"}}Bitwarden Sync{{else}}{{.Item.Type}}{{end}}</p>
      <h2 class="text-2xl font-semibold tracking-tight text-zinc-50">{{.Item.Name}}</h2>
      {{if ne (printf "%s" .Item.Type) "sync"}}<p class="text-sm text-zinc-400 mt-1">{{.VPNLabel}}</p>{{else}}<p class="text-sm text-zinc-400 mt-1">Source folder entry for Private vault pulls</p>{{end}}
    </div>
    <div class="flex flex-wrap gap-2">
      {{if eqType .Item.Type "sync"}}
      <button type="button" @click="runSync = !runSync" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Run sync</button>
      {{else if and .Caps.Connect (ne (printf "%s" .Item.Type) "credential")}}
      <form method="POST" action="/items/{{.Item.ID}}/connect"><button class="px-4 py-2 bg-emerald-600 hover:bg-emerald-500 rounded-lg text-sm font-medium">Connect</button></form>
      {{if .Caps.ActiveVPN}}<form method="POST" action="/vpn/disconnect"><input type="hidden" name="return" value="/items/{{.Item.ID}}"/><button class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm border border-zinc-700">Disconnect VPN</button></form>{{end}}
      {{else if not .Caps.Connect}}<a href="{{.DeepLink}}" class="inline-block px-4 py-2 bg-zinc-800 rounded-lg border border-zinc-600 text-sm">Open in Desktop App</a>{{end}}
      <button type="button" @click="edit = !edit" class="px-4 py-2 bg-zinc-800 hover:bg-zinc-700 rounded-lg text-sm border border-zinc-700" x-text="edit ? 'Close edit' : 'Edit'"></button>
    </div>
  </div>

{{if .Error}}<p class="text-red-400 text-sm bg-red-950/40 border border-red-900 rounded-lg px-3 py-2 whitespace-pre-wrap">{{.Error}}</p>{{end}}
{{if .Notice}}<p class="text-emerald-400 text-sm bg-emerald-950/30 border border-emerald-900/40 rounded-lg px-3 py-2">{{.Notice}}</p>{{end}}
{{if .Caps.ActiveVPN}}<p class="text-sm text-amber-300">VPN tunnel up: {{.Caps.ActiveVPN}} - stays up until Disconnect.</p>{{end}}

  {{if eqType .Item.Type "sync"}}
  <div x-show="runSync" x-cloak class="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4 space-y-3">
    <p class="text-xs text-zinc-500">Pull personal + org logins from Vaultwarden into the encrypted Private/Shared vault snapshot. Master password is not stored.</p>
    <form method="POST" action="/items/{{.Item.ID}}/bitwarden-sync" class="space-y-2">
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
      {{if ne (printf "%s" .Item.Type) "sync"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">VPN</dt><dd class="text-zinc-200 text-right">{{.VPNLabel}}{{if .EffectiveVPN}} <span class="text-zinc-500">({{.EffectiveVPN}})</span>{{end}}</dd></div>
      {{end}}
      {{if or (eqType .Item.Type "rdp") (eqType .Item.Type "ssh")}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Host</dt><dd class="font-mono text-zinc-200">{{if .Host}}{{.Host}}{{else}}—{{end}}{{if .Port}}:{{.Port}}{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Username</dt><dd class="text-zinc-200">{{if .Username}}{{.Username}}{{else}}<span class="text-zinc-600">from vault</span>{{end}}</dd></div>
      {{end}}
      {{if eqType .Item.Type "web"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">URL</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .URL}}{{.URL}}{{else}}—{{end}}</dd></div>
      {{end}}
      {{if eqType .Item.Type "vpn"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Provider</dt><dd class="text-zinc-200">{{if .Provider}}{{.Provider}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Config</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .ConfigName}}{{.ConfigName}}{{else}}—{{end}}</dd></div>
      {{end}}
      {{if eqType .Item.Type "sync"}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Vaultwarden</dt><dd class="font-mono text-zinc-200 truncate max-w-[20rem]">{{if .VaultURL}}{{.VaultURL}}{{else}}—{{end}}</dd></div>
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Email</dt><dd class="text-zinc-200">{{if .SyncEmail}}{{.SyncEmail}}{{else}}—{{end}}</dd></div>
      {{if .Notes}}<div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Notes</dt><dd class="text-zinc-200 text-right">{{.Notes}}</dd></div>{{end}}
      {{else}}
      <div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Vault search</dt><dd class="font-mono text-zinc-200">{{if .VaultSearch}}{{.VaultSearch}}{{else}}—{{end}}</dd></div>
      {{if .Item.CredentialCipherID}}<div class="flex justify-between gap-4 px-4 py-2.5"><dt class="text-zinc-500">Cipher ID</dt><dd class="font-mono text-xs text-zinc-400 truncate max-w-[16rem]">{{.Item.CredentialCipherID}}</dd></div>{{end}}
      {{end}}
    </dl>
  </div>

  <div x-show="edit" x-cloak class="rounded-xl border border-zinc-800 bg-zinc-900/70 p-4">
    <p class="text-xs uppercase tracking-wider text-zinc-500 mb-3">Edit entry</p>
    <form method="POST" action="/items/{{.Item.ID}}" class="grid grid-cols-1 sm:grid-cols-2 gap-2">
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
      <input name="username" value="{{.Username}}" placeholder="Username" x-show="typ !== 'vpn' && typ !== 'web' && typ !== 'credential' && typ !== 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="url" value="{{.URL}}" placeholder="https://…" x-show="typ === 'web'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="provider" x-show="typ === 'vpn'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="wireguard" {{if eq .Provider "wireguard"}}selected{{end}}>WireGuard</option>
        <option value="openvpn" {{if eq .Provider "openvpn"}}selected{{end}}>OpenVPN</option>
      </select>
      <input name="config_name" value="{{.ConfigName}}" placeholder="VPN config path / name" x-show="typ === 'vpn'" class="px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="vault_url" type="url" value="{{.VaultURL}}" placeholder="Vaultwarden URL" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="email" type="email" value="{{.SyncEmail}}" placeholder="Vaultwarden email" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="notes" value="{{.Notes}}" placeholder="Notes" x-show="typ === 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <select name="vpn_mode" x-model="vpnMode" x-show="typ !== 'vpn' && typ !== 'sync' && typ !== 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="inherit" {{if eqMode .Item.VPNMode "inherit"}}selected{{end}}>VPN: inherited (parent folder)</option>
        <option value="none" {{if eqMode .Item.VPNMode "none"}}selected{{end}}>VPN: none</option>
        <option value="specific" {{if eqMode .Item.VPNMode "specific"}}selected{{end}}>VPN: this entry…</option>
      </select>
      <select name="vpn_item_id" x-show="typ !== 'vpn' && typ !== 'sync' && typ !== 'credential' && vpnMode === 'specific'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm">
        <option value="">Select VPN</option>
        {{range .VPNItems}}<option value="{{.ID}}" {{if eq .ID (deref $.Item.VPNItemID)}}selected{{end}}>{{.Name}}</option>{{end}}
      </select>
      <input name="credential_cipher_id" value="{{if .Item.CredentialCipherID}}{{.Item.CredentialCipherID}}{{end}}" placeholder="Vault cipher ID (optional)" x-show="typ !== 'sync'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"/>
      <input name="vault_search" value="{{.VaultSearch}}" placeholder="Vault search (e.g. #ARCNET_SSH)" x-show="typ !== 'sync' && typ !== 'credential'" class="sm:col-span-2 px-3 py-2 bg-zinc-950 border border-zinc-700 rounded-lg text-sm"
        hx-get="/vault/search" hx-trigger="keyup changed delay:200ms" hx-target="#vault-hits-edit"/>
      <div id="vault-hits-edit" class="sm:col-span-2 max-h-32 overflow-auto border border-zinc-800 rounded-lg" x-show="typ !== 'sync' && typ !== 'credential'"></div>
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

{{define "vault_search"}}{{if not .Unlocked}}<p class="px-4 py-2 text-zinc-500 text-sm">Unlock the personal vault first.</p>
{{else}}{{range .Hits}}
<button type="button" class="block w-full text-left px-4 py-2 hover:bg-zinc-800 text-sm" onclick="document.querySelector('[name=credential_cipher_id]').value='{{.ID}}'; document.querySelector('[name=vault_search]') && (document.querySelector('[name=vault_search]').value='{{.Name}}')">
  <span class="font-medium">{{.Name}}</span> <span class="text-zinc-500 text-xs">{{.Username}}</span>
</button>
{{else}}<p class="px-4 py-2 text-zinc-500 text-sm">No personal logins match.</p>{{end}}{{end}}{{end}}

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
      <a href="/vault" class="text-xs px-3 py-1.5 rounded-md {{if not .Shared}}bg-emerald-600/90 text-white{{else}}text-zinc-400 hover:text-zinc-200{{end}}">Private</a>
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
  <form method="GET" action="{{if .Shared}}/vault/shared{{else}}/vault{{end}}" class="flex gap-2">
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
  <a href="/datasources" class="inline-block text-sm px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white">Unlock datasource</a>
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
