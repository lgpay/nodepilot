package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"nodepilot/internal/config"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"
	"nodepilot/internal/store"
)

func TestValidCertDomain(t *testing.T) {
	valid := []string{"example.com", "*.example.com", "a.b.example-1.co"}
	for _, d := range valid {
		if !validCertDomain(d) {
			t.Errorf("expected %q to be valid", d)
		}
	}
	invalid := []string{"", "localhost", "--flag", "../etc/passwd", "*.a.*.com", "-bad.com", "bad-.com", "a..b.com", "a/b.com", "a b.com"}
	for _, d := range invalid {
		if validCertDomain(d) {
			t.Errorf("expected %q to be invalid", d)
		}
	}
}

func TestCertSubDir(t *testing.T) {
	cp, _, _ := agentCertPathsForDomain("*.example.com")
	if got := certSubDir(model.Certificate{CertPath: cp}); got != "_.example.com" {
		t.Fatalf("expected _.example.com, got %q", got)
	}
	if got := certSubDir(model.Certificate{CertPath: "/opt/nodepilot-agent/certs/fullchain.pem"}); got != "" {
		t.Fatalf("expected empty subDir for legacy cert path, got %q", got)
	}
}

func TestNotifierConfigEncryptMaskPreserve(t *testing.T) {
	config.Init(filepath.Join(t.TempDir(), "n.db"))

	enc, err := mergeAndEncryptNotifierConfig(`{"bot_token":"123:secret","chat_id":"42"}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if !secret.IsEncrypted(enc) || strings.Contains(enc, "123:secret") {
		t.Fatalf("expected encrypted config without plaintext, got %q", enc)
	}

	masked := maskNotifierConfig(enc)
	if strings.Contains(masked, "123:secret") || !strings.Contains(masked, notifierSecretMask) {
		t.Fatalf("expected masked bot_token, got %q", masked)
	}

	// Updating chat_id while sending mask placeholder should preserve original bot_token.
	enc2, err := mergeAndEncryptNotifierConfig(`{"bot_token":"******","chat_id":"99"}`, enc)
	if err != nil {
		t.Fatal(err)
	}
	plain2, err := decryptNotifierConfig(enc2)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(plain2), &m); err != nil {
		t.Fatal(err)
	}
	if m["bot_token"] != "123:secret" || m["chat_id"] != "99" {
		t.Fatalf("expected preserved bot_token and updated chat_id, got %#v", m)
	}
}

func TestRedactRequestPath(t *testing.T) {
	if got := redactRequestPath("/api/v1/sub/abc123token"); got != "/api/v1/sub/[REDACTED]" {
		t.Fatalf("unexpected redacted sub path: %q", got)
	}
	if got := redactRequestPath("/api/v1/qr/abc123token"); got != "/api/v1/qr/[REDACTED]" {
		t.Fatalf("unexpected redacted qr path: %q", got)
	}
	if got := redactRequestPath("/api/v1/nodes"); got != "/api/v1/nodes" {
		t.Fatalf("unexpected non-secret path: %q", got)
	}
}

func TestMigrateSubscriptionTokensSkipsWrongKeyCiphertext(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "mig.db")
	config.Init(dbPath)
	if err := store.Init(dbPath); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := store.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	// Encrypt with current key (legacy unprefixed ciphertext)
	rawCT, err := secret.Encrypt(strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	g := model.SubscriptionGroup{Name: "g1", Token: rawCT, Enabled: true}
	if err := store.DB.Create(&g).Error; err != nil {
		t.Fatal(err)
	}

	// Close first DB handle before reopening (required on Windows for TempDir cleanup).
	if sqlDB, err := store.DB.DB(); err == nil {
		_ = sqlDB.Close()
	}

	// Simulate wrong master key on next startup: migration must NOT double-encrypt rawCT!
	origKey := config.MasterKey
	config.MasterKey = []byte("0123456789abcdef0123456789abcdef")
	defer func() { config.MasterKey = origKey }()

	if err := store.Init(dbPath); err != nil {
		t.Fatal(err)
	}
	var got model.SubscriptionGroup
	if err := store.DB.First(&got, g.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Token != rawCT {
		t.Fatalf("migration corrupted ciphertext under wrong key: got %q, want %q", got.Token, rawCT)
	}
}
