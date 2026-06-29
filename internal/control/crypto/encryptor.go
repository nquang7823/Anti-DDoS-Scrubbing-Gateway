package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

type Encryptor struct {
	key []byte
}

func NewEncryptor() (*Encryptor, error) {
	hexKey := os.Getenv("ANTIDDOS_ENCRYPTION_KEY")
	if hexKey == "" {
		return nil, errors.New("ANTIDDOS_ENCRYPTION_KEY environment variable is not set")
	}

	key, err := hex.DecodeString(hexKey)
	if err != nil {
		return nil, errors.New("failed to decode hex encryption key")
	}

	if len(key) != 32 {
		return nil, errors.New("encryption key must be exactly 32 bytes (256 bits)")
	}

	return &Encryptor{key: key}, nil
}

func (e *Encryptor) Encrypt(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("plaintext cannot be empty")
	}

	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// 12-byte IV for GCM
	iv := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}

	// Seal appends the ciphertext and the 16-byte tag to iv (destination)
	// Output format: IV (12 bytes) || Ciphertext || GCM Tag (16 bytes)
	ciphertext := gcm.Seal(iv, iv, plaintext, nil)
	return ciphertext, nil
}

func (e *Encryptor) Decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	iv := ciphertext[:nonceSize]
	actualCiphertext := ciphertext[nonceSize:]

	plaintext, err := gcm.Open(nil, iv, actualCiphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

func MaskSensitive(value string) string {
	return "*****"
}
