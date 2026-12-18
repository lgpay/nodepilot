package agent

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"nodepilot/internal/auth"
	"nodepilot/internal/httputil"
)

// cfg 保存 agent 运行配置
var cfg AgentConfig

// heartbeatInterval 心跳间隔(秒)，可被控制面动态调整
var heartbeatInterval = 30
var heartbeatIntervalMu sync.RWMutex

func getHeartbeatInterval() int {
	heartbeatIntervalMu.RLock()
	defer heartbeatIntervalMu.RUnlock()
	return heartbeatInterval
}

func setHeartbeatInterval(v int) {
	heartbeatIntervalMu.Lock()
	heartbeatInterval = v
	heartbeatIntervalMu.Unlock()
}

// version agent 版本号，由 cmd/agent 通过 ldflags 注入（见 main.go）
var version = "0.1.0"

// SetVersion 设置 agent 版本号（构建期 -ldflags "-X nodepilot/internal/agent.version=..."）。
func SetVersion(v string) {
	if v != "" {
		version = v
	}
}

// AgentConfig agent 启动参数
type AgentConfig struct {
	Token     string
	Addr      string
	ServerURL string
	NodeID    string
	ConfigDir string
	CertDir   string
}

// SetConfig 设置 agent 配置
func SetConfig(c AgentConfig) {
	cfg = c
}

// TokenMiddleware 校验管理端下发的 Bearer token
func TokenMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authz := c.GetHeader("Authorization")
		t := strings.TrimPrefix(authz, "Bearer ")
		if !auth.CheckNodeToken(t, auth.TokenHash(cfg.Token)) {
			c.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}

// RegisterRoutes 注册 agent HTTP 路由
func RegisterRoutes(r *gin.Engine) {
	ag := r.Group("/agent/v1")
	ag.Use(TokenMiddleware())
	{
		ag.PUT("/config", PutConfig)
		ag.PUT("/cert", PutCert)
		ag.GET("/health", func(c *gin.Context) { c.JSON(200, gin.H{"ok": true}) })
		ag.GET("/status", GetStatus)
	}
}

// PutCert 接收管理端下发的证书文件内容并落盘
func PutCert(c *gin.Context) {
	var body struct {
		SubDir  string `json:"sub_dir"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid request body"})
		return
	}
	if body.CertPEM == "" || body.KeyPEM == "" {
		c.JSON(400, gin.H{"error": "cert_pem and key_pem required"})
		return
	}
	if !isSafeCertSubDir(body.SubDir) {
		c.JSON(400, gin.H{"error": "invalid sub_dir"})
		return
	}
	if err := ReceiveCert(body.SubDir, body.CertPEM, body.KeyPEM, body.CAPEM); err != nil {
		log.Printf("[agent] save cert failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to save certificate"})
		return
	}
	c.JSON(200, gin.H{"ok": true, "paths": CertPaths(body.SubDir)})
}

// configMu 串行化 PutConfig，避免并发下发竞争同一配置路径
var configMu sync.Mutex

// PutConfig 接收管理端下发的 xray 配置：写盘 + 重启 xray
func PutConfig(c *gin.Context) {
	var body struct {
		Version    int             `json:"version"`
		XrayConfig json.RawMessage `json:"xray_config"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": "invalid request body"})
		return
	}
	configMu.Lock()
	defer configMu.Unlock()

	if err := os.MkdirAll(cfg.ConfigDir, 0755); err != nil {
		log.Printf("[agent] mkdir config dir failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to prepare config dir"})
		return
	}
	path := filepath.Join(cfg.ConfigDir, "config.json")
	// 先写独立临时文件并校验，通过后才原子替换正式路径，避免坏配置留在磁盘或并发互相覆盖。
	// 注意：临时文件必须以 .json 结尾——xray 按文件扩展名识别配置格式，
	// 若用 .tmp 后缀，xray run -test 会报 "Failed to get format" 导致校验永远失败。
	tmpFile, err := os.CreateTemp(cfg.ConfigDir, "config-*.tmp.json")
	if err != nil {
		log.Printf("[agent] create temp config failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to write config"})
		return
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(body.XrayConfig); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		log.Printf("[agent] write temp config failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to write config"})
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("[agent] close temp config failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to write config"})
		return
	}
	_ = os.Chmod(tmpPath, 0644)
	if err := Validate(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("[agent] config validation failed: %v", err)
		c.JSON(400, gin.H{"error": "config validation failed", "detail": err.Error(), "version": body.Version})
		return
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("[agent] write config failed: %v", err)
		c.JSON(500, gin.H{"error": "failed to write config"})
		return
	}
	if err := Restart(path); err != nil {
		log.Printf("[agent] xray start failed: %v", err)
		c.JSON(500, gin.H{"error": "config written but xray start failed", "version": body.Version})
		return
	}
	c.JSON(200, gin.H{"accepted": true, "version": body.Version})
}

// GetStatus 返回 agent / xray 状态
func GetStatus(c *gin.Context) {
	c.JSON(200, gin.H{
		"agent_version": version,
		"xray_running":  IsXrayRunning(),
		"config_path":   GetConfigPath(),
	})
}

// StartHeartbeat 周期向管理端上报心跳，同时做 xray 进程看护（崩溃自动拉起）。
// 控制面可在心跳响应中下发新的间隔，这里动态调整，无需重启 agent。
func StartHeartbeat(interval time.Duration) {
	setHeartbeatInterval(int(interval / time.Second))
	startBackground()
	go func() {
		defer finishBackground()
		EnsureXrayRunning()
		postHeartbeat()
		for {
			timer := time.NewTimer(time.Duration(getHeartbeatInterval()) * time.Second)
			select {
			case <-timer.C:
				EnsureXrayRunning()
				postHeartbeat()
			case <-backgroundStop:
				if !timer.Stop() {
					<-timer.C
				}
				return
			}
		}
	}()
}

func postHeartbeat() {
	cpuPct, memPct := CollectSystemMetrics()
	body, _ := json.Marshal(map[string]interface{}{
		"agent_version":      version,
		"cpu":                cpuPct,
		"mem":                memPct,
		"xray_running":       IsXrayRunning(),
		"heartbeat_interval": getHeartbeatInterval(),
		"timestamp":          time.Now().Format(time.RFC3339),
	})
	url := strings.TrimRight(cfg.ServerURL, "/") + "/api/v1/nodes/" + cfg.NodeID + "/heartbeat"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		log.Printf("[agent] heartbeat build error: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	client := httputil.AgentClient(10 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[agent] heartbeat failed: %v", err)
		return
	}
	defer resp.Body.Close()
	// 控制面返回 403 说明节点已被停用或到期：立即停止 xray 并挂起看护，避免继续放行流量
	if resp.StatusCode == http.StatusForbidden {
		log.Printf("[agent] node disabled or expired by control plane (HTTP 403), stopping xray")
		Suspend()
		return
	}
	// 控制面在响应中返回期望的心跳间隔，动态调整本地定时（无需重启）
	var r struct {
		HeartbeatInterval int `json:"heartbeat_interval"`
	}
	if resp.StatusCode == 200 {
		Resume()
		if dec := json.NewDecoder(resp.Body); dec.Decode(&r) == nil && r.HeartbeatInterval >= 5 && r.HeartbeatInterval <= 86400 {
			if r.HeartbeatInterval != getHeartbeatInterval() {
				log.Printf("[agent] heartbeat interval adjusted to %ds by control plane", r.HeartbeatInterval)
				setHeartbeatInterval(r.HeartbeatInterval)
			}
		}
	}
}
