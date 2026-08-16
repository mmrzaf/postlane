package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const keyBytes = 32

type Box struct {
	aead cipher.AEAD
}

func New(encodedKey string) (*Box, error) {
	encodedKey = strings.TrimSpace(encodedKey)
	if encodedKey == "" {
		return nil, errors.New("secret encryption key is required")
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(encodedKey)
	}
	if err != nil || len(key) != keyBytes {
		return nil, errors.New("secret encryption key must be base64-encoded 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create AES-GCM: %w", err)
	}
	return &Box{aead: aead}, nil
}

func (b *Box) Seal(plaintext []byte) ([]byte, error) {
	if b == nil || b.aead == nil {
		return nil, errors.New("secret box is not initialized")
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate encryption nonce: %w", err)
	}
	out := make([]byte, 1+len(nonce), 1+len(nonce)+len(plaintext)+b.aead.Overhead())
	out[0] = 1
	copy(out[1:], nonce)
	out = b.aead.Seal(out, nonce, plaintext, nil)
	return out, nil
}

func (b *Box) Open(ciphertext []byte) ([]byte, error) {
	if b == nil || b.aead == nil {
		return nil, errors.New("secret box is not initialized")
	}
	if len(ciphertext) < 1+b.aead.NonceSize()+b.aead.Overhead() || ciphertext[0] != 1 {
		return nil, errors.New("invalid encrypted secret")
	}
	nonce := ciphertext[1 : 1+b.aead.NonceSize()]
	plaintext, err := b.aead.Open(nil, nonce, ciphertext[1+b.aead.NonceSize():], nil)
	if err != nil {
		return nil, errors.New("decrypt secret")
	}
	return plaintext, nil
}
