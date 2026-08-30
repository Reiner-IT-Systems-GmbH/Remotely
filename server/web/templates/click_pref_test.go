package templates

import (
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestSettingsCatalogClickPref(t *testing.T) {
	html := RenderToString(SettingsContent(SettingsPage{}))
	for _, want := range []string{`id="interface"`, `clickPref()`, "Single click", "Double click", "Open entries with"} {
		if !strings.Contains(html, want) {
			t.Fatalf("settings missing %q", want)
		}
	}
}

func TestShellEmbeddedWebDock(t *testing.T) {
	html := RenderToString(Shell(ShellData{Capabilities: models.Capabilities{Connect: true, Desktop: true}}))
	for _, want := range []string{"openWebSession", "sessionOpen", `kind === 'web'`} {
		if !strings.Contains(html, want) {
			t.Fatalf("shell missing %q", want)
		}
	}
}

func TestShellEntryDblclick(t *testing.T) {
	html := RenderToString(Shell(ShellData{Capabilities: models.Capabilities{Connect: true, Desktop: true}}))
	if !strings.Contains(html, `data-connect="1"`) {
		t.Fatal("expected data-connect on desktop shell")
	}
	if !strings.Contains(html, `@dblclick="onRowClick($event, row)"`) {
		t.Fatal("sidebar must handle double-click")
	}
	if !strings.Contains(html, "openOnDoubleClick") {
		t.Fatal("expected click-mode helper")
	}
}

func TestFolderGridDblclick(t *testing.T) {
	html := RenderToString(FolderContent(FolderPage{
		Folder:     &models.Folder{ID: "f", Name: "F"},
		ChildCards: []FolderChildCard{{ID: "c", Name: "C"}},
		Items:      []ItemRow{{Item: models.Item{ID: "i", Name: "I", Type: models.ItemTypeRDP}}},
	}))
	if !strings.Contains(html, `@dblclick="$store.catalog.onEntryEvent`) {
		t.Fatal("folder grid must handle double-click")
	}
	if !strings.Contains(html, `data-kind="rdp"`) {
		t.Fatal("grid items should expose type as data-kind")
	}
}

func TestLoginBusyOverlay(t *testing.T) {
	html := RenderToString(LoginPage())
	for _, want := range []string{`id="remotely-busy"`, "busyThenSubmit", "Signing in…", `action="/login"`, "animate-spin"} {
		if !strings.Contains(html, want) {
			t.Fatalf("login missing %q", want)
		}
	}
}

func TestDatasourcesUnlockBusy(t *testing.T) {
	html := RenderToString(DatasourcesPage(DatasourcesData{
		AutoUnlockID: "ds-1",
		Items:        []models.Datasource{{ID: "ds-1", Name: "RHW", ServerURL: "http://127.0.0.1:8080", Email: "a@b.c"}},
	}))
	for _, want := range []string{`id="remotely-busy"`, "busyThenSubmit", "Unlocking… signing in and syncing catalog", `/datasources/ds-1/connect`, "preventDefault"} {
		if !strings.Contains(html, want) {
			t.Fatalf("datasources missing %q", want)
		}
	}
	if strings.Contains(html, "setTimeout(() => { busy = true") {
		t.Fatal("unlock spinner must not wait on setTimeout after native submit")
	}
}

func TestShellBusyOverlayOutsidePageContent(t *testing.T) {
	html := RenderToString(Shell(ShellData{Capabilities: models.Capabilities{Desktop: true}}))
	busyAt := strings.Index(html, `id="remotely-busy"`)
	pageAt := strings.Index(html, `id="page-content"`)
	if busyAt < 0 || pageAt < 0 {
		t.Fatal("shell must include busy overlay and page-content")
	}
	if busyAt < pageAt {
		t.Fatal("busy overlay must sit outside page-content so it is not clipped")
	}
	if !strings.Contains(html, "busyThenSubmit") {
		t.Fatal("shell must intercept unlock/login submits")
	}
}

func TestShellConnectHidesBusyOnAnyHtmxResult(t *testing.T) {
	html := RenderToString(Shell(ShellData{Capabilities: models.Capabilities{Desktop: true, Connect: true}}))
	for _, want := range []string{
		`id="connect-error"`,
		`id="connect-cred-modal"`,
		"needCredentials",
		"openCredPrompt",
		`user.value = ''`,
		"connect_username",
		"connectDone",
		"htmx:afterRequest",
		"showConnectError",
		"Dismiss",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("shell missing %q", want)
		}
	}
	if strings.Contains(html, `indexOf('/connect')`) {
		t.Fatal("busy overlay must hide after any HTMX result, not only when the final URL still contains /connect")
	}
}

func TestItemConnectFormDismissesBusy(t *testing.T) {
	html := RenderToString(ItemDetail(ItemPage{
		Item: &models.Item{ID: "it1", Name: "DC", Type: models.ItemTypeRDP},
		Caps: models.Capabilities{Connect: true},
	}))
	if !strings.Contains(html, `hx-on::after-request="remotelyBusy(false)"`) {
		t.Fatal("Connect form must drop the overlay when the HTMX request finishes")
	}
}

func TestItemPromptBoot(t *testing.T) {
	html := RenderToString(ItemDetail(ItemPage{
		Item:       &models.Item{ID: "it1", Name: "DC", Type: models.ItemTypeRDP},
		Host:       "10.0.0.1",
		PromptOpen: true,
		Caps:       models.Capabilities{Connect: true},
	}))
	if !strings.Contains(html, `id="connect-cred-boot"`) || !strings.Contains(html, `data-open="1"`) {
		t.Fatal("prompt=1 must boot the sign-in dialog")
	}
	if strings.Contains(html, `data-user=`) {
		t.Fatal("sign-in dialog must not prefill a username")
	}
}

func TestBusyOverlayStartsHidden(t *testing.T) {
	html := RenderToString(LoginPage())
	if !strings.Contains(html, `id="remotely-busy" class="hidden `) && !strings.Contains(html, `id="remotely-busy" class="hidden`) {
		t.Fatal("busy overlay must start with Tailwind hidden, not HTML hidden+flex")
	}
	if strings.Contains(html, `id="remotely-busy" hidden class="`) {
		t.Fatal("HTML hidden loses to Tailwind flex and leaves Working… stuck on screen")
	}
	if !strings.Contains(html, `#remotely-busy.hidden{display:none !important}`) && !strings.Contains(html, `#remotely-busy.hidden{display:none !important;}`) {
		t.Fatal("need !important hide so Tailwind flex cannot unmask the overlay")
	}
}

