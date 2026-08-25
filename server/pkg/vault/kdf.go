package vault

import (
	"crypto/sha256"
	"golang.org/x/crypto/argon2"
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
