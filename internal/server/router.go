package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"nodepilot/internal/auth"
	"nodepilot/internal/model"
	"nodepilot/internal/store"
)

// redactRequestPath 对包含敏感 token 的订阅/二维码路由进行日志脱敏。
func redactRequestPath(path string) string {
	for _, prefix := range []string{"/api/v1/sub/", "/api/v1/qr/"} {
		if strings.HasPrefix(path, prefix) {
			return prefix + "[REDACTED]"
		}
	}
	return path
}

// trustedProxiesFromEnv 读取 NP_TRUSTED_PROXIES（逗号分隔 IP/CIDR）；
// 默认 nil（不信任任何代理头），防止攻击者伪造 X-Forwarded-For 绕过登录限流。
func trustedProxiesFromEnv() []string {
	raw := strings.TrimSpace(os.Getenv("NP_TRUSTED_PROXIES"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// NewRouter 构建管理端 HTTP 路由（/api/v1）
// webDir 非空时在该目录下提供 index.html 作为 Web 管理界面（运行目录与项目目录隔离）
func NewRouter(webDir string) *gin.Engine {
	r := gin.New()
	r.Use(gin.LoggerWithFormatter(func(p gin.LogFormatterParams) string {
		return fmt.Sprintf("[GIN] %s | %3d | %13v | %15s | %-7s %q\n",
			p.TimeStamp.Format("2006/01/02 - 15:04:05"),
			p.StatusCode,
			p.Latency,
			p.ClientIP,
			p.Method,
			redactRequestPath(p.Path),
		)
	}), gin.Recovery(), SecurityHeadersMiddleware())
	_ = r.SetTrustedProxies(trustedProxiesFromEnv())

	// 免鉴权存活/就绪检查（供负载均衡、Docker、Uptime Kuma 探测）
	r.GET("/healthz", HealthzHandler)

	v1 := r.Group("/api/v1")

	// 公开：管理员登录（加 IP 速率限制，防暴力破解）
	v1.POST("/auth/login", LoginRateLimit(20, time.Minute), LoginHandler)
	v1.POST("/auth/logout", AuthMiddleware(), LogoutHandler)
	v1.POST("/auth/change-password", AuthMiddleware(), ChangePassword)

	// 管理员受保护接口
	authed := v1.Group("")
	authed.Use(AuthMiddleware())
	{
		authed.GET("/nodes", ListNodes)
		authed.POST("/nodes", CreateNode)
		authed.GET("/nodes/:id", GetNode)
		authed.GET("/nodes/:id/install", NodeInstall)
		authed.GET("/nodes/:id/traffic", NodeTraffic)
		authed.PATCH("/nodes/:id", UpdateNode)
		authed.DELETE("/nodes/:id", DeleteNode)

		authed.GET("/nodes/:id/inbounds", ListInbounds)
		authed.GET("/inbounds", ListAllInbounds)
		authed.POST("/nodes/:id/inbounds", CreateInbound)
		authed.PUT("/inbounds/:id", UpdateInbound)
		authed.DELETE("/inbounds/:id", DeleteInbound)

		authed.GET("/inbounds/:id/clients", ListClients)
		authed.POST("/inbounds/:id/clients", CreateClient)
		authed.PUT("/clients/:id", UpdateClient)
		authed.DELETE("/clients/:id", DeleteClient)

		authed.POST("/nodes/:id/config/sync", SyncNode)
		authed.GET("/nodes/:id/config/versions", ListConfigVersions)

		authed.GET("/subscriptions", ListSubscriptions)
		authed.POST("/subscriptions", CreateSubscription)
		authed.GET("/subscriptions/:id", GetSubscriptionDetail)
		authed.PATCH("/subscriptions/:id", UpdateSubscription)
		authed.DELETE("/subscriptions/:id", DeleteSubscription)

		// 全局 TLS 证书（管理端签发泛域名 + 分发）
		authed.GET("/certs", ListCerts)
		authed.POST("/certs", CreateCert)
		authed.GET("/certs/:id", GetCert)
		authed.DELETE("/certs/:id", DeleteCert)
		authed.POST("/certs/:id/renew", RenewCert)
		authed.POST("/certs/:id/distribute", DistributeCert)

		// 流量统计聚合
		authed.GET("/stats/overview", StatsOverview)

		// IP 归属查询（自动识别节点区域）
		authed.GET("/geo", GeoLookup)
		// 维护：重新识别所有节点地理归属并写回（节点 IP 迁移后缓存/记录失准时）
		authed.POST("/admin/refresh-node-regions", RefreshNodeRegions)

		// 全局设置
		authed.GET("/settings", GetSettings)
		authed.PUT("/settings", UpdateSettings)

		// 预警通知渠道（邮件 / 企业微信 / Telegram）
		authed.GET("/notifiers", ListNotifiers)
		authed.POST("/notifiers", CreateNotifier)
		authed.GET("/notifiers/:id", GetNotifier)
		authed.PATCH("/notifiers/:id", UpdateNotifier)
		authed.DELETE("/notifiers/:id", DeleteNotifier)
		authed.POST("/notifiers/:id/test", TestNotifier)
	}

	// 节点 token 受保护接口（agent 上报）
	nodeAuth := v1.Group("")
	nodeAuth.Use(NodeTokenMiddleware())
	{
		nodeAuth.POST("/nodes/:id/heartbeat", Heartbeat)
		nodeAuth.POST("/nodes/:id/traffic", Traffic) // MVP 占位
	}

	// 对外订阅端点（token 校验，非 JWT）
	v1.GET("/sub/:token", GetSubscription)
	v1.GET("/qr/:token", GetSubscriptionQR)

	// 自托管 ACL4SSR 规则镜像（公开，客户端 rule-provider / RULE-SET 引用）
	// *name 匹配含子目录的规则名（如 Ruleset/GoogleFCM.list）
	v1.GET("/rules/*name", GetRuleFile)

	// Web 管理界面（单页 index.html）
	if webDir != "" {
		if idx := filepath.Join(webDir, "index.html"); fileExists(idx) {
			r.StaticFile("/", idx)
		}
		// favicon：从 webDir 提供；浏览器自动请求 /favicon.ico，双别名兜底
		if fp := filepath.Join(webDir, "favicon.png"); fileExists(fp) {
			r.StaticFile("/favicon.png", fp)
			r.StaticFile("/favicon.ico", fp)
		}
		// 品牌 logo：页头 / 登录卡片品牌区引用（web/logo.png）
		if fp := filepath.Join(webDir, "logo.png"); fileExists(fp) {
			r.StaticFile("/logo.png", fp)
		}
		// 品牌 lockup（横版图文）：登录卡片品牌区引用（web/lockup.png）
		if fp := filepath.Join(webDir, "lockup.png"); fileExists(fp) {
			r.StaticFile("/lockup.png", fp)
		}
		// 概览页世界地图使用的 Natural Earth 110m 陆地拓扑数据。
		if fp := filepath.Join(webDir, "land-110m.json"); fileExists(fp) {
			r.StaticFile("/land-110m.json", fp)
		}
		if fp := filepath.Join(webDir, "d3.min.js"); fileExists(fp) {
			r.StaticFile("/d3.min.js", fp)
		}
		if fp := filepath.Join(webDir, "topojson-client.min.js"); fileExists(fp) {
			r.StaticFile("/topojson-client.min.js", fp)
		}
		if fp := filepath.Join(webDir, "inbound-config.js"); fileExists(fp) {
			r.StaticFile("/inbound-config.js", fp)
		}
		if fp := filepath.Join(webDir, "inbound-ui.js"); fileExists(fp) {
			r.StaticFile("/inbound-ui.js", fp)
		}
	}

	return r
}

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// AuthMiddleware 校验管理员 JWT，并在 MustChangePwd 时拦截除修改密码外的所有接口。
func AuthMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		authz := c.GetHeader("Authorization")
		t := strings.TrimPrefix(authz, "Bearer ")
		if t == "" {
			c.AbortWithStatusJSON(401, gin.H{"error": "missing token"})
			return
		}
		claims, err := auth.ParseJWT(t)
		if err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": "invalid token"})
			return
		}
		username, ok := claims["sub"].(string)
		if !ok || strings.TrimSpace(username) == "" {
			c.AbortWithStatusJSON(401, gin.H{"error": "invalid token subject"})
			return
		}
		var admin model.Admin
		if err := store.DB.Where("username = ?", username).First(&admin).Error; err != nil {
			c.AbortWithStatusJSON(401, gin.H{"error": "admin not found"})
			return
		}
		// JWT 版本校验：改密后 Admin.TokenVersion 递增，旧 token（ver 缺失或不匹配）立即失效。
		ver, ok := claims["ver"].(float64)
		if !ok || int(ver) != admin.TokenVersion {
			c.AbortWithStatusJSON(401, gin.H{"error": "token revoked, please login again"})
			return
		}
		// 首次启动随机密码未修改前，仅放行修改密码接口（强制改密）。
		if admin.MustChangePwd && !strings.HasSuffix(c.FullPath(), "/auth/change-password") {
			c.AbortWithStatusJSON(403, gin.H{"error": "please change password first", "must_change_pwd": true})
			return
		}
		c.Next()
	}
}

// SecurityHeadersMiddleware 为所有响应附加基础 Web 安全头。
func SecurityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		h := c.Writer.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Next()
	}
}

// HealthzHandler 检查服务与 SQLite 数据库连通性。
func HealthzHandler(c *gin.Context) {
	if store.DB == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unhealthy", "error": "database not initialized"})
		return
	}
	sqlDB, err := store.DB.DB()
	if err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unhealthy", "error": "database handle unavailable"})
		return
	}
	if err := sqlDB.Ping(); err != nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "unhealthy", "error": "database ping failed"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

// loginLimit 基于 IP 的固定窗口速率限制（无第三方依赖）。
const maxLoginLimitTrackedIPs = 10000

type loginLimit struct {
	mu       sync.Mutex
	hits     map[string]int
	window   time.Time
	maxHits  int
	interval time.Duration
}

// LoginRateLimit 限制每个 IP 在 interval 内最多 max 次登录尝试。
func LoginRateLimit(max int, interval time.Duration) gin.HandlerFunc {
	lim := &loginLimit{
		hits:     map[string]int{},
		window:   time.Now(),
		maxHits:  max,
		interval: interval,
	}
	return func(c *gin.Context) {
		ip := c.ClientIP()
		lim.mu.Lock()
		// 窗口到期则重置
		if time.Since(lim.window) >= lim.interval {
			lim.hits = map[string]int{}
			lim.window = time.Now()
		}
		n, exists := lim.hits[ip]
		if !exists && len(lim.hits) >= maxLoginLimitTrackedIPs {
			lim.mu.Unlock()
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "too many login attempts globally, try later"})
			return
		}
		if n >= lim.maxHits {
			lim.mu.Unlock()
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "too many attempts, try later"})
			return
		}
		lim.hits[ip] = n + 1
		lim.mu.Unlock()
		c.Next()
	}
}

// NodeTokenMiddleware 校验节点 Bearer token（比对 sha256(bearer) 与存储的 TokenHash）
func NodeTokenMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := c.Param("id")
		node, err := getNode(c, id)
		if err != nil {
			c.AbortWithStatusJSON(404, gin.H{"error": "node not found"})
			return
		}
		authz := c.GetHeader("Authorization")
		t := strings.TrimPrefix(authz, "Bearer ")
		if !auth.CheckNodeToken(t, node.TokenHash) {
			c.AbortWithStatusJSON(401, gin.H{"error": "unauthorized"})
			return
		}
		c.Next()
	}
}
