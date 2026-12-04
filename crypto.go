package welink

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
)

// WeLink's Java example uses the first 16 UTF-8 bytes of the secret and
// concatenates two separately Base64-encoded values (16-byte IV, GCM output).
func robotCipher(secret string) (cipher.AEAD, error) {
	if len(secret) < 16 {
		return nil, errors.New("WeLink robot secret must contain at least 16 bytes")
	}
	block, err := aes.NewCipher([]byte(secret)[:16])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithNonceSize(block, 16)
}
func encrypt(secret string, plain []byte) (string, error) {
	g, err := robotCipher(secret)
	if err != nil {
		return "", err
	}
	iv := make([]byte, g.NonceSize())
	if _, err = io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(
		iv,
	) + base64.StdEncoding.EncodeToString(
		g.Seal(nil, iv, plain, nil),
	), nil
}
func decrypt(secret, value string) ([]byte, error) {
	g, err := robotCipher(secret)
	if err != nil {
		return nil, err
	}
	n := base64.StdEncoding.EncodedLen(g.NonceSize())
	invalid := errors.New("invalid WeLink encrypted message")
	if len(value) <= n {
		return nil, invalid
	}
	iv, err := base64.StdEncoding.DecodeString(value[:n])
	if err != nil || len(iv) != g.NonceSize() {
		return nil, invalid
	}
	data, err := base64.StdEncoding.DecodeString(value[n:])
	if err != nil {
		return nil, invalid
	}
	plain, err := g.Open(nil, iv, data, nil)
	if err != nil {
		return nil, invalid
	}
	return plain, nil
}
