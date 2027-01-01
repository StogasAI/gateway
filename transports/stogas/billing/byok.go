package billing

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	byokCiphertextVersion = "v1"
	byokHKDFSalt          = "stogas:byok:encryption:salt:v1"
	byokHKDFInfo          = "stogas:byok:encryption:key:v1"
	byokAADPrefix         = "stogas:byok:key:v1"
	byokMinimumSecretSize = 32
)

// byokCipher seals the secrets of stored credentials and opens them. Only gateways hold its key, so
// Control stores what it can never read again.
type byokCipher struct {
	aead cipher.AEAD
}

func newByokCipher(masterSecret string) (*byokCipher, error) {
	if len(masterSecret) < byokMinimumSecretSize {
		return nil, fmt.Errorf("BYOK encryption secret must contain at least %d bytes", byokMinimumSecretSize)
	}
	key, err := hkdf.Key(sha512.New, []byte(masterSecret), []byte(byokHKDFSalt), byokHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("derive BYOK encryption key: %w", err)
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		return nil, fmt.Errorf("initialize BYOK encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize BYOK authenticated encryption: %w", err)
	}
	return &byokCipher{aead: aead}, nil
}

// byokContext is what a secret is sealed to, so that it opens as no other credential's.
func byokContext(byokID, organizationID, provider string) []byte {
	return []byte(strings.Join([]string{byokAADPrefix, byokID, organizationID, provider}, "\x00"))
}

func (c *byokCipher) encrypt(secret, byokID, organizationID, provider string) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("BYOK cipher is unavailable")
	}
	if strings.TrimSpace(secret) == "" {
		return "", errors.New("BYOK key is empty")
	}
	nonce := make([]byte, c.aead.NonceSize())
	rand.Read(nonce)
	sealed := c.aead.Seal(nil, nonce, []byte(secret), byokContext(byokID, organizationID, provider))
	encode := base64.RawURLEncoding.EncodeToString
	return byokCiphertextVersion + "." + encode(nonce) + "." + encode(sealed), nil
}

func (c *byokCipher) decrypt(ciphertext, byokID, organizationID, provider string) (string, error) {
	if c == nil || c.aead == nil {
		return "", errors.New("BYOK cipher is unavailable")
	}
	parts := strings.Split(ciphertext, ".")
	if len(parts) != 3 || parts[0] != byokCiphertextVersion {
		return "", errors.New("unsupported BYOK ciphertext")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(nonce) != c.aead.NonceSize() {
		return "", errors.New("invalid BYOK ciphertext nonce")
	}
	encrypted, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(encrypted) < c.aead.Overhead() {
		return "", errors.New("invalid BYOK ciphertext body")
	}
	plaintext, err := c.aead.Open(nil, nonce, encrypted, byokContext(byokID, organizationID, provider))
	if err != nil {
		return "", errors.New("BYOK ciphertext authentication failed")
	}
	defer clear(plaintext)
	secret := string(plaintext)
	if strings.TrimSpace(secret) == "" {
		return "", errors.New("BYOK key is empty")
	}
	return secret, nil
}
