package http

import "testing"

func TestLocalPathFromReferer(t *testing.T) {
	if g := localPathFromReferer("https://evil.example/steal", "/"); g != "/steal" {
		t.Fatalf("got %s", g)
	}
	if g := localPathFromReferer("https://host/items/abc?x=1", "/"); g != "/items/abc" {
		t.Fatalf("got %s", g)
	}
	if g := localPathFromReferer("//evil", "/safe"); g != "/safe" {
		t.Fatalf("got %s", g)
	}
	if g := localPathFromReferer("", "/"); g != "/" {
		t.Fatalf("got %s", g)
	}
}

func TestIsLocalPath(t *testing.T) {
	if isLocalPath("https://x") || isLocalPath("//x") || isLocalPath("items") {
		t.Fatal("rejected paths accepted")
	}
	if !isLocalPath("/items/abc") {
		t.Fatal("local path rejected")
	}
}
