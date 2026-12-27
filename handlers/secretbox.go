package handlers

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
)

// secretbox encrypts credentials kept in the database.
type secretbox struct{ aead cipher.AEAD }

func newSecretbox(secret string) (*secretbox, error) {
	key := sha256.Sum256([]byte(secret))
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	return &secretbox{aead: aead}, err
}

// seal encrypts plaintext. open needs the same context, so that a value
// copied to another row is useless there.
func (b *secretbox) seal(plaintext, context string) string {
	return base64.StdEncoding.EncodeToString(b.aead.Seal(nil, nil, []byte(plaintext), []byte(context)))
}

func (b *secretbox) open(sealed, context string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", err
	}
	plaintext, err := b.aead.Open(nil, nil, raw, []byte(context))
	return string(plaintext), err
}
