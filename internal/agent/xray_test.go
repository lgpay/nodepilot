package agent

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPutConfigConcurrentNoRace(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	SetConfig(AgentConfig{
		Token:     "test-token",
		ConfigDir: dir,
		CertDir:   filepath.Join(dir, "certs"),
	})
	// Use a nonexistent xray binary so Validate/Restart take the graceful fallback path.
	SetXrayBin(filepath.Join(dir, "nonexistent-xray"))

	r := gin.New()
	RegisterRoutes(r)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(v int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPut, "/agent/v1/config", bytes.NewBufferString(`{"version":1,"xray_config":{"inbounds":[]}}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer test-token")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Errorf("PutConfig status = %d, body = %s", w.Code, w.Body.String())
			}

			sreq := httptest.NewRequest(http.MethodGet, "/agent/v1/status", nil)
			sreq.Header.Set("Authorization", "Bearer test-token")
			sw := httptest.NewRecorder()
			r.ServeHTTP(sw, sreq)
			if sw.Code != http.StatusOK {
				t.Errorf("GetStatus status = %d", sw.Code)
			}
		}(i)
	}
	wg.Wait()
}

func TestHeartbeatForbiddenSuspendsXray(t *testing.T) {
	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"ok":true,"heartbeat_interval":30}`))
		}
	}))
	defer srv.Close()

	SetConfig(AgentConfig{
		Token:     "test-token",
		NodeID:    "1",
		ServerURL: srv.URL,
	})
	SetConfigPath("")
	Resume()

	status = http.StatusForbidden
	postHeartbeat()
	mu.Lock()
	suspended := xraySuspended
	mu.Unlock()
	if !suspended {
		t.Fatalf("expected xraySuspended=true after HTTP 403 heartbeat")
	}

	status = http.StatusOK
	postHeartbeat()
	mu.Lock()
	suspended = xraySuspended
	mu.Unlock()
	if suspended {
		t.Fatalf("expected xraySuspended=false after HTTP 200 heartbeat")
	}
}

func TestTrafficUploadRetainsPendingOnFailure(t *testing.T) {
	pendingTrafficMu.Lock()
	pendingTraffic = map[string]*trafficStatItem{}
	pendingTrafficMu.Unlock()

	var status int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	defer srv.Close()

	SetConfig(AgentConfig{
		Token:     "test-token",
		NodeID:    "1",
		ServerURL: srv.URL,
	})

	// First attempt fails with HTTP 500 -> pending delta must be retained.
	status = http.StatusInternalServerError
	items := mergePendingTraffic(map[string]*trafficStatItem{
		"u1": {Email: "u1", Up: 100, Down: 200},
	})
	uploadTrafficItems(items)

	pendingTrafficMu.Lock()
	cur := pendingTraffic["u1"]
	pendingTrafficMu.Unlock()
	if cur == nil || cur.Up != 100 || cur.Down != 200 {
		t.Fatalf("expected failed upload to retain pending traffic, got %#v", cur)
	}

	// Second attempt succeeds -> pending delta is cleared.
	status = http.StatusOK
	items = mergePendingTraffic(nil)
	uploadTrafficItems(items)

	pendingTrafficMu.Lock()
	_, exists := pendingTraffic["u1"]
	pendingTrafficMu.Unlock()
	if exists {
		t.Fatalf("expected pending traffic to be cleared after HTTP 200")
	}
}
