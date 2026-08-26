package http

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDatasourceResultURLEncodesError(t *testing.T) {
	req := httptest.NewRequest("POST", "/datasources/ds1/connect", nil)
	got := (&Handlers{}).datasourceResultURL(req, "ds1", "catalog sync failed: timeout", "")
	if !strings.HasPrefix(got, "/datasources?") {
		t.Fatalf("%s", got)
	}
	if !strings.Contains(got, "unlock=ds1") || !strings.Contains(got, "error=") {
		t.Fatalf("missing fields %s", got)
	}
	if strings.Contains(got, " ") {
		t.Fatalf("error must be encoded: %s", got)
	}
}
