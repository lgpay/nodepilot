package secret

import (
	"strings"
	"testing"

	"nodepilot/internal/config"
)

func withTestMasterKey(t *testing.T, key []byte) {
	t.Helper()
	orig := config.MasterKey
	config.MasterKey = key
	t.Cleanup(func() { config.MasterKey = orig })
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	withTestMasterKey(t, []byte("0123456789abcdef0123456789abcdef"))

	ct, err := Encrypt("super-secret-token")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if ct == "super-secret-token" || ct == "" {
		t.Fatalf("expected non-empty ciphertext different from plaintext, got %q", ct)
	}
	pt, err := Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if pt != "super-secret-token" {
		t.Fatalf("Decrypt mismatch: got %q, want %q", pt, "super-secret-token")
	}

	// Empty string decrypts to empty string.
	if pt, err := Decrypt(""); err != nil || pt != "" {
		t.Fatalf("expected empty decrypt to succeed, got (%q, %v)", pt, err)
	}
}

func TestEncryptDecryptPrefixed(t *testing.T) {
	withTestMasterKey(t, []byte("0123456789abcdef0123456789abcdef"))

	if ct, err := EncryptPrefixed(""); err != nil || ct != "" {
		t.Fatalf("empty EncryptPrefixed: (%q, %v)", ct, err)
	}
	if pt, err := DecryptPrefixed(""); err != nil || pt != "" {
		t.Fatalf("empty DecryptPrefixed: (%q, %v)", pt, err)
	}

	ct, err := EncryptPrefixed("hello-world")
	if err != nil {
		t.Fatalf("EncryptPrefixed: %v", err)
	}
	if !IsEncrypted(ct) || !strings.HasPrefix(ct, EncryptedPrefix) {
		t.Fatalf("expected prefix %q, got %q", EncryptedPrefix, ct)
	}
	pt, err := DecryptPrefixed(ct)
	if err != nil || pt != "hello-world" {
		t.Fatalf("DecryptPrefixed: got (%q, %v)", pt, err)
	}

	// Wrong key must fail authentication.
	config.MasterKey = []byte("fedcba9876543210fedcba9876543210")
	if _, err := DecryptPrefixed(ct); err == nil {
		t.Fatalf("expected error decrypting with wrong key")
	}
}

func TestDecryptInvalidInputs(t *testing.T) {
	withTestMasterKey(t, []byte("0123456789abcdef0123456789abcdef"))

	if _, err := Decrypt("not-valid-base64!!!"); err == nil {
		t.Fatalf("expected error for invalid base64")
	}
	if _, err := Decrypt("AAAA"); err == nil {
		t.Fatalf("expected error for short ciphertext")
	}
}
