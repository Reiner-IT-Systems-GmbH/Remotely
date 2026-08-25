package datasource

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveListDelete(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	// UserConfigDir on darwin is ~/Library/Application Support
	os.Setenv("XDG_CONFIG_HOME", dir)
	s := &Store{path: filepath.Join(dir, "datasources.json")}
	got, err := s.Save(Source{Name: "RHW", ServerURL: "http://127.0.0.1:8080/", Email: "Admin@localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID == "" || got.ServerURL != "http://127.0.0.1:8080" || got.Email != "admin@localhost" {
		t.Fatalf("%+v", got)
	}
	list, _, err := s.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list %v %v", list, err)
	}
	if err := s.SetActive(got.ID); err != nil {
		t.Fatal(err)
	}
	_, active, _ := s.List()
	if active != got.ID {
		t.Fatalf("active %s", active)
	}
	if err := s.Delete(got.ID); err != nil {
		t.Fatal(err)
	}
	list, active, _ = s.List()
	if len(list) != 0 || active != "" {
		t.Fatalf("after delete %+v %q", list, active)
	}
}
