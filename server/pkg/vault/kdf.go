package vault

import (
	"crypto/sha256"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
)

func PBKDF2SHA256(password string, salt []byte, iterations, keyLen int) ([]byte, error) {
	if iterations <= 0 {
		iterations = 600000
	}
	return pbkdf2.Key([]byte(password), salt, iterations, keyLen, sha256.New), nil
}

func Argon2idKey(password string, salt []byte, iterations, memory, parallelism, keyLen int) ([]byte, error) {
	if iterations <= 0 {
		iterations = 3
	}
	if memory <= 0 {
		memory = 64 * 1024
	}
	if parallelism <= 0 {
		parallelism = 4
	}
	return argon2.IDKey([]byte(password), salt, uint32(iterations), uint32(memory), uint8(parallelism), uint32(keyLen)), nil
}

// StretchMasterKey expands a 32-byte Bitwarden master key to enc+mac (64 bytes) via HKDF-Expand.
func StretchMasterKey(masterKey []byte) []byte {
	if len(masterKey) >= 64 {
		out := make([]byte, 64)
		copy(out, masterKey[:64])
		return out
	}
	enc := hkdfExpand(masterKey, "enc", 32)
	mac := hkdfExpand(masterKey, "mac", 32)
	out := make([]byte, 64)
	copy(out, enc)
	copy(out[32:], mac)
	return out
}

func hkdfExpand(prk []byte, info string, length int) []byte {
	r := hkdf.Expand(sha256.New, prk, []byte(info))
	out := make([]byte, length)
	_, _ = io.ReadFull(r, out)
	return out
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}
