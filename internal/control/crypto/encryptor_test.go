package crypto

import (
	"os"
	"testing"
)

func setupTestKey(t *testing.T, hexKey string) {
	os.Setenv("ANTIDDOS_ENCRYPTION_KEY", hexKey)
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	keyHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	setupTestKey(t, keyHex)

	enc, err := NewEncryptor()
	if err != nil {
		t.Fatalf("Failed to initialize encryptor: %v", err)
	}

	plaintext := []byte("secret telegram bot token")
	ciphertext, err := enc.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	decrypted, err := enc.Decrypt(ciphertext)
	if err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("Expected decrypted %s, got %s", string(plaintext), string(decrypted))
	}
}

func TestDecryptWithWrongKey(t *testing.T) {
	keyHex1 := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	keyHex2 := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	setupTestKey(t, keyHex1)
	enc1, _ := NewEncryptor()

	plaintext := []byte("secret info")
	ciphertext, err := enc1.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// Change key to a different key and try decrypting
	setupTestKey(t, keyHex2)
	enc2, err := NewEncryptor()
	if err != nil {
		t.Fatalf("Failed to initialize second encryptor: %v", err)
	}

	_, err = enc2.Decrypt(ciphertext)
	if err == nil {
		t.Error("Expected decryption to fail with a different key, but it succeeded")
	}
}

func TestMaskSensitive(t *testing.T) {
	val := "my_sensitive_token"
	masked := MaskSensitive(val)
	if masked != "*****" {
		t.Errorf("Expected masked value to be *****, got %s", masked)
	}
}

func TestNilOrEmptyInput(t *testing.T) {
	keyHex := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	setupTestKey(t, keyHex)

	enc, _ := NewEncryptor()

	// Nil input
	_, err := enc.Encrypt(nil)
	if err == nil {
		t.Error("Expected error when encrypting nil input")
	}

	// Empty input
	_, err = enc.Encrypt([]byte{})
	if err == nil {
		t.Error("Expected error when encrypting empty byte slice")
	}
}
