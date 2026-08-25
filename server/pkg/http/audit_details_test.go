package http

import (
	"strings"
	"testing"

	"github.com/rhw/remotely/server/pkg/models"
)

func TestItemConnectDetails(t *testing.T) {
	it := &models.Item{
		ID: "abc", Name: "Jump", Type: models.ItemTypeRDP,
		Settings: []byte(`{"host":"10.1.2.3","port":3389}`),
	}
	got := itemConnectDetails(it, "admin@localhost")
	if !strings.Contains(got, "10.1.2.3") || !strings.Contains(got, "rdp") || !strings.Contains(got, "admin@localhost") {
		t.Fatal(got)
	}
}
