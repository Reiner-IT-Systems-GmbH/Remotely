package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// EncString is a Bitwarden cipher string: `{type}.{iv}|{data}|{mac}`.
type EncString struct {
	Type int    `json:"type"`
	Data string `json:"data"` // iv|ciphertext|mac (base64 parts)
}

func (e *EncString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		parsed, err := ParseEncString(s)
		if err != nil {
			return err
		}
		*e = parsed
		return nil
	}
	type raw EncString
	return json.Unmarshal(b, (*raw)(e))
}

func ParseEncString(s string) (EncString, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return EncString{}, errors.New("empty enc string")
	}
	if strings.Contains(s, "|") {
		dot := strings.IndexByte(s, '.')
		if dot > 0 && dot < 4 {
			typ, err := strconv.Atoi(s[:dot])
			if err != nil {
				return EncString{}, fmt.Errorf("enc type: %w", err)
			}
			payload := s[dot+1:]
			if parts := strings.Split(payload, "|"); len(parts) == 2 || len(parts) == 3 {
				return EncString{Type: typ, Data: payload}, nil
			}
		}
		if parts := strings.Split(s, "|"); len(parts) == 3 {
			return EncString{Type: 2, Data: s}, nil
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) == 3 {
		return EncString{Type: 2, Data: strings.Join(parts, "|")}, nil
	}
	return EncString{}, fmt.Errorf("invalid enc string")
}

func (e EncString) Decrypt(key []byte) (string, error) {
	es := e
	if strings.Contains(e.Data, ".") && !strings.Contains(e.Data, "|") {
		parsed, err := ParseEncString(e.Data)
		if err == nil {
			es = parsed
		}
	} else if strings.HasPrefix(e.Data, "0.") || strings.HasPrefix(e.Data, "1.") || strings.HasPrefix(e.Data, "2.") {
		parsed, err := ParseEncString(e.Data)
		if err == nil {
			es = parsed
		}
	}
	if es.Type == 0 {
		return DecryptType0(es.Data, key)
	}
	if es.Type != 2 {
		return "", fmt.Errorf("unsupported enc type %d", es.Type)
	}
	return DecryptType2(es.Data, key)
}

func DecryptType0(data string, key []byte) (string, error) {
	if len(key) < 32 {
		return "", errors.New("key too short")
	}
	parts := strings.Split(data, "|")
	if len(parts) != 2 {
		return "", errors.New("invalid type 0 enc string")
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return "", err
	}
	if len(ct)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext not block-aligned")
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	plain, err = pkcs7Unpad(plain)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func DecryptType2(data string, key []byte) (string, error) {
	if len(key) < 64 {
		return "", errors.New("key too short")
	}
	parts := strings.Split(data, "|")
	if len(parts) != 3 {
		parts = strings.Split(data, ".")
	}
	if len(parts) != 3 {
		return "", errors.New("invalid enc string format")
	}
	iv, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	ct, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	mac, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	encKey := key[:32]
	macKey := key[32:64]
	expected := hmacSHA256(macKey, append(iv, ct...))
	if !hmac.Equal(mac, expected) {
		return "", errors.New("mac mismatch")
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", err
	}
	if len(ct)%aes.BlockSize != 0 {
		return "", errors.New("ciphertext not block-aligned")
	}
	plain := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ct)
	plain, err = pkcs7Unpad(plain)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

func EncryptType2(plain string, key []byte) (string, error) {
	if len(key) < 64 {
		return "", errors.New("key too short")
	}
	padded := pkcs7Pad([]byte(plain), aes.BlockSize)
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key[:32])
	if err != nil {
		return "", err
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	mac := hmacSHA256(key[32:64], append(iv, ct...))
	return "2." + base64.StdEncoding.EncodeToString(iv) + "|" +
		base64.StdEncoding.EncodeToString(ct) + "|" +
		base64.StdEncoding.EncodeToString(mac), nil
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func pkcs7Pad(data []byte, block int) []byte {
	n := block - (len(data) % block)
	return append(data, bytes.Repeat([]byte{byte(n)}, n)...)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty")
	}
	n := int(data[len(data)-1])
	if n == 0 || n > len(data) {
		return nil, errors.New("bad padding")
	}
	return data[:len(data)-n], nil
}
