package datasource

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type Source struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	ServerURL string     `json:"server_url"`
	Email     string     `json:"email"`
	VaultURL  string     `json:"vault_url,omitempty"`
	LastSync  *time.Time `json:"last_sync,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type fileData struct {
	ActiveID string   `json:"active_id"`
	Items    []Source `json:"datasources"`
}

type Store struct {
	mu   sync.Mutex
	path string
}

func Open() (*Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	base := filepath.Join(dir, "remotely")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	return &Store{path: filepath.Join(base, "datasources.json")}, nil
}

func (s *Store) List() ([]Source, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.load()
	if err != nil {
		return nil, "", err
	}
	return data.Items, data.ActiveID, nil
}

func (s *Store) Get(id string) (*Source, error) {
	items, _, err := s.List()
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].ID == id {
			return &items[i], nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Store) Save(src Source) (Source, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.load()
	if err != nil {
		return src, err
	}
	src.ServerURL = strings.TrimRight(strings.TrimSpace(src.ServerURL), "/")
	src.Email = strings.ToLower(strings.TrimSpace(src.Email))
	src.Name = strings.TrimSpace(src.Name)
	src.VaultURL = strings.TrimRight(strings.TrimSpace(src.VaultURL), "/")
	if src.ServerURL == "" || src.Email == "" {
		return src, fmt.Errorf("server URL and email are required")
	}
	now := time.Now().UTC()
	if src.ID == "" {
		src.ID = uuid.NewString()
		src.CreatedAt = now
		src.UpdatedAt = now
		if src.Name == "" {
			src.Name = src.ServerURL
		}
		data.Items = append(data.Items, src)
	} else {
		found := false
		for i := range data.Items {
			if data.Items[i].ID == src.ID {
				src.CreatedAt = data.Items[i].CreatedAt
				src.UpdatedAt = now
				if src.LastSync == nil {
					src.LastSync = data.Items[i].LastSync
				}
				if src.VaultURL == "" {
					src.VaultURL = data.Items[i].VaultURL
				}
				data.Items[i] = src
				found = true
				break
			}
		}
		if !found {
			src.CreatedAt = now
			src.UpdatedAt = now
			data.Items = append(data.Items, src)
		}
	}
	return src, s.write(data)
}

func (s *Store) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.load()
	if err != nil {
		return err
	}
	out := data.Items[:0]
	for _, it := range data.Items {
		if it.ID != id {
			out = append(out, it)
		}
	}
	data.Items = out
	if data.ActiveID == id {
		data.ActiveID = ""
	}
	return s.write(data)
}

func (s *Store) SetActive(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.load()
	if err != nil {
		return err
	}
	data.ActiveID = id
	return s.write(data)
}

func (s *Store) SetLastSync(id string, ts time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := s.load()
	if err != nil {
		return err
	}
	for i := range data.Items {
		if data.Items[i].ID == id {
			t := ts
			data.Items[i].LastSync = &t
			data.Items[i].UpdatedAt = time.Now().UTC()
			return s.write(data)
		}
	}
	return os.ErrNotExist
}

func CatalogPath(id string) string {
	dir, _ := os.UserConfigDir()
	return filepath.Join(dir, "remotely", "ds-"+id+".catalog.db")
}

func (s *Store) load() (fileData, error) {
	b, err := os.ReadFile(s.path)
	if errorsIsNotExist(err) {
		return fileData{}, nil
	}
	if err != nil {
		return fileData{}, err
	}
	var data fileData
	if err := json.Unmarshal(b, &data); err != nil {
		return fileData{}, err
	}
	return data, nil
}

func (s *Store) write(data fileData) error {
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, b, 0o600)
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}
