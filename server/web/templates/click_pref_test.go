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
