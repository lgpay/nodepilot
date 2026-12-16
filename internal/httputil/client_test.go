package httputil

import (
	"testing"
	"time"

	"nodepilot/internal/config"
)

func TestAgentClientReusesSharedTransport(t *testing.T) {
	orig := config.AgentTLSVerify
	defer func() { config.AgentTLSVerify = orig }()

	config.AgentTLSVerify = true
	c1 := AgentClient(5 * time.Second)
	c2 := AgentClient(10 * time.Second)
	if c1.Transport != c2.Transport {
		t.Fatalf("expected shared verified Transport across AgentClient calls")
	}

	config.AgentTLSVerify = false
	c3 := AgentClient(5 * time.Second)
	c4 := AgentClient(10 * time.Second)
	if c3.Transport != c4.Transport {
		t.Fatalf("expected shared insecure Transport across AgentClient calls")
	}
	if c1.Transport == c3.Transport {
		t.Fatalf("expected verified and insecure transports to be distinct")
	}
}
