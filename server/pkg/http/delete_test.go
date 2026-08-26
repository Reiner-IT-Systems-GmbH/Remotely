package http

import "testing"

func TestParseCatalogSel(t *testing.T) {
	kind, id, ok := parseCatalogSel("folder:abc")
	if !ok || kind != "folder" || id != "abc" {
		t.Fatalf("folder:abc -> %s %s %v", kind, id, ok)
	}
	kind, id, ok = parseCatalogSel(" item:xyz-1 ")
	if !ok || kind != "item" || id != "xyz-1" {
		t.Fatalf("item trim -> %s %s %v", kind, id, ok)
	}
	if _, _, ok := parseCatalogSel("folder:"); ok {
		t.Fatal("empty id accepted")
	}
	if _, _, ok := parseCatalogSel("folder"); ok {
		t.Fatal("missing colon accepted")
	}
	if _, _, ok := parseCatalogSel("vpn:abc"); ok {
		t.Fatal("unknown kind accepted")
	}
}

func TestWithQuery(t *testing.T) {
	got := withQuery("/folders/a", "ok", "deleted 1")
	if got != "/folders/a?ok=deleted+1" {
		t.Fatalf("got %s", got)
	}
	got = withQuery("/folders/a?edit=1", "ok", "x")
	if got != "/folders/a?edit=1&ok=x" && got != "/folders/a?ok=x&edit=1" {
		t.Fatalf("got %s", got)
	}
}
