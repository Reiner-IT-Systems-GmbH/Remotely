package keychain

import (
	"errors"
	"os"
)

// Store saves a secret in the OS keychain. Stub uses env/file fallback for dev.
type Store struct {
	namespace string
}

func New(namespace string) *Store {
	return &Store{namespace: namespace}
}

func (s *Store) Save(key, value string) error {
	path := s.path(key)
	return os.WriteFile(path, []byte(value), 0o600)
}

func (s *Store) Load(key string) (string, error) {
	b, err := os.ReadFile(s.path(key))
	if errors.Is(err, os.ErrNotExist) {
		return "", errors.New("key not found")
	}
	return string(b), err
}

func (s *Store) path(key string) string {
	dir, _ := os.UserConfigDir()
	return dir + "/remotely/" + s.namespace + "_" + key + ".key"
}
