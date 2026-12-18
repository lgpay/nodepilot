package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInitGeneratesAndPersistsKeys(t *testing.T) {
	t.Setenv("NP_JWT_SECRET", "")
	t.Setenv("NP_MASTER_KEY", "")
	t.Setenv("NP_AGENT_TLS_VERIFY", "")

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	Init(dbPath)
	firstJWT := string(JWTSecret)
	firstMaster := string(MasterKey)

	if len(firstJWT) != 64 {
		t.Fatalf("expected 64-char hex JWT secret, got len=%d", len(firstJWT))
	}
	if len(firstMaster) != 32 {
		t.Fatalf("expected 32-byte derived master key, got len=%d", len(firstMaster))
	}
	if !AgentTLSVerify {
		t.Fatalf("expected AgentTLSVerify default true")
	}

	// Re-init on same dbPath must load the exact same persisted keys.
	Init(dbPath)
	if string(JWTSecret) != firstJWT {
		t.Fatalf("JWT secret changed across Init calls")
	}
	if string(MasterKey) != firstMaster {
		t.Fatalf("MasterKey changed across Init calls")
	}

	for _, name := range []string{".nodepilot_jwt_secret", ".nodepilot_master_key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("expected key file %s to exist: %v", name, err)
		}
	}
}

func TestInitRespectsEnvOverrides(t *testing.T) {
	t.Setenv("NP_JWT_SECRET", "env-jwt-secret-value")
	t.Setenv("NP_MASTER_KEY", "0123456789abcdef0123456789abcdef-extra")
	t.Setenv("NP_AGENT_TLS_VERIFY", "false")

	Init(filepath.Join(t.TempDir(), "test.db"))

	if string(JWTSecret) != "env-jwt-secret-value" {
		t.Fatalf("unexpected JWTSecret: %q", string(JWTSecret))
	}
	if string(MasterKey) != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("unexpected truncated MasterKey: %q", string(MasterKey))
	}
	if AgentTLSVerify {
		t.Fatalf("expected AgentTLSVerify=false")
	}
}

func TestInitAgentOnlySetsTLSVerify(t *testing.T) {
	t.Setenv("NP_AGENT_TLS_VERIFY", "true")
	InitAgent()
	if !AgentTLSVerify {
		t.Fatalf("expected AgentTLSVerify=true")
	}

	t.Setenv("NP_AGENT_TLS_VERIFY", "FALSE")
	InitAgent()
	if AgentTLSVerify {
		t.Fatalf("expected AgentTLSVerify=false")
	}
}
