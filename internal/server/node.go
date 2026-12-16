package server

import (
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"nodepilot/internal/auth"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"
	"nodepilot/internal/store"
	"nodepilot/internal/subscription"
)

// maxTrafficReportPerItem 单条流量上报上限（字节）。agent 每 60s 采集一次，
// 按 12Gbps 级别带宽估算单次增量约 90GB，此处取 100GB 作宽松上限，
// 超出即视为可疑（被攻破的 agent 灌入虚增），直接丢弃。
const maxTrafficReportPerItem = 100 << 30

// getNode 按 id 取节点（id 可为数字主键）
func getNode(c *gin.Context, id string) (*model.Node, error) {
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		return nil, err
	}
	return &node, nil
}

// ---- 认证 ----

func LoginHandler(c *gin.Context) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	var admin model.Admin
	if err := store.DB.Where("username = ?", body.Username).First(&admin).Error; err != nil ||
		!auth.CheckPassword(body.Password, admin.PasswordHash) {
		slog.Info("audit", "action", "admin_login_failed", "username", body.Username)
		c.JSON(401, gin.H{"error": "invalid credentials"})
		return
	}
	token, err := auth.IssueJWT(admin.Username, admin.TokenVersion)
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "admin_login", "username", admin.Username)
	c.JSON(200, gin.H{"token": token, "must_change_pwd": admin.MustChangePwd})
}

func LogoutHandler(c *gin.Context) {
	// MVP：无服务端会话存储，由客户端丢弃 token
	c.JSON(200, gin.H{"ok": true})
}

// ChangePassword 修改当前管理员密码（需校验旧密码）
func ChangePassword(c *gin.Context) {
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if len(body.NewPassword) < 8 {
		c.JSON(400, gin.H{"error": "新密码长度不能少于 8 位"})
		return
	}
	authz := c.GetHeader("Authorization")
	t := strings.TrimPrefix(authz, "Bearer ")
	claims, err := auth.ParseJWT(t)
	if err != nil {
		c.JSON(401, gin.H{"error": "invalid token"})
		return
	}
	username, _ := claims["sub"].(string)
	var admin model.Admin
	if err := store.DB.Where("username = ?", username).First(&admin).Error; err != nil {
		c.JSON(404, gin.H{"error": "admin not found"})
		return
	}
	if !auth.CheckPassword(body.OldPassword, admin.PasswordHash) {
		c.JSON(401, gin.H{"error": "旧密码不正确"})
		return
	}
	hash, err := auth.HashPassword(body.NewPassword)
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	newVersion := admin.TokenVersion + 1
	if err := store.DB.Model(&admin).Updates(map[string]interface{}{
		"password_hash":   hash,
		"must_change_pwd": false,
		"token_version":   newVersion, // 递增使已签发旧 token 失效
	}).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	newToken, err := auth.IssueJWT(admin.Username, newVersion)
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "admin_change_password", "username", admin.Username)
	c.JSON(200, gin.H{"ok": true, "token": newToken})
}

// ---- 节点 CRUD ----

func CreateNode(c *gin.Context) {
	var body struct {
		Name                string  `json:"name"`
		Address             string  `json:"address"`
		Region              string  `json:"region"`
		City                string  `json:"city"`
		Latitude            float64 `json:"latitude"`
		Longitude           float64 `json:"longitude"`
		Tags                string  `json:"tags"`
		PortRange           string  `json:"port_range"`
		MonthlyTrafficBytes int64   `json:"monthly_traffic_bytes"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		c.JSON(400, gin.H{"error": "节点名称不能为空"})
		return
	}
	if _, _, err := net.SplitHostPort(strings.TrimSpace(body.Address)); err != nil {
		c.JSON(400, gin.H{"error": "节点地址格式不正确，请使用 host:port"})
		return
	}
	if !validPortRange(body.PortRange) {
		c.JSON(400, gin.H{"error": "端口范围格式不正确（如 10000-20000,30000-40000）"})
		return
	}
	token := auth.GenToken()
	tokenEnc, err := secret.Encrypt(token)
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	node := model.Node{
		Name:                strings.TrimSpace(body.Name),
		Address:             strings.TrimSpace(body.Address),
		Region:              strings.TrimSpace(body.Region),
		City:                strings.TrimSpace(body.City),
		Latitude:            body.Latitude,
		Longitude:           body.Longitude,
		Tags:                strings.TrimSpace(body.Tags),
		PortRange:           strings.TrimSpace(body.PortRange),
		MonthlyTrafficBytes: body.MonthlyTrafficBytes,
		TokenHash:           auth.TokenHash(token),
		TokenEnc:            tokenEnc,
		Enabled:             true,
		Status:              "offline",
		Connectivity:        "ok",
	}
	if err := store.DB.Create(&node).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	// token 仅在创建时明文返回一次，用于部署 agent（之后再获取请走 /nodes/:id/install）
	slog.Info("audit", "action", "node_create", "id", node.ID, "name", node.Name)
	c.JSON(201, gin.H{"id": node.ID, "token": token, "address": node.Address})
}

func ListNodes(c *gin.Context) {
	var nodes []model.Node
	// 不返回 Token 字段
	store.DB.Select("id,name,address,region,city,latitude,longitude,tags,enabled,status,connectivity,agent_version,cpu,mem,last_heartbeat,port_range,monthly_traffic_bytes,expires_at,created_at").
		Find(&nodes)
	for i := range nodes {
		nodes[i].Flag = subscription.FlagEmoji(nodes[i].Region)
	}
	c.JSON(200, nodes)
}

func GetNode(c *gin.Context) {
	id := c.Param("id")
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	var versions []model.ConfigVersion
	if err := store.DB.Where("node_id = ?", node.ID).Order("version desc").Limit(20).Find(&versions).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	node.Flag = subscription.FlagEmoji(node.Region)
	// 不再返回明文 token；需要重新获取部署命令请调用 /nodes/:id/install
	c.JSON(200, gin.H{"node": node, "config_versions": versions})
}

// NodeInstall 生成该节点对应的 agent 一键安装命令：预填管理端地址、节点 token、节点 id、
// agent 监听端口。节点注册后即可把此命令拿到节点服务器执行，自动安装 xray + agent 并接入本管理端。
func NodeInstall(c *gin.Context) {
	id := c.Param("id")
	node, err := getNode(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	// 管理端面地址：优先用设置的 panel_base_url；否则取管理员当前访问地址（即节点应回连的地址）。
	panelURL, _ := store.GetSetting("panel_base_url")
	if panelURL == "" {
		scheme := c.GetHeader("X-Forwarded-Proto")
		if scheme == "" {
			if c.Request.TLS != nil {
				scheme = "https"
			} else {
				scheme = "http"
			}
		}
		panelURL = scheme + "://" + c.Request.Host
	}
	if err := validatePanelURL(panelURL); err != nil {
		c.JSON(500, gin.H{"error": "invalid panel_base_url"})
		return
	}
	// agent 监听端口：取节点 address 的端口部分；缺省 :8081。
	addr := ":8081"
	if i := strings.LastIndex(node.Address, ":"); i >= 0 {
		addr = ":" + node.Address[i+1:]
	}
	scriptURL := "https://github.com/lgpay/nodepilot/raw/main/scripts/install-agent.sh"
	// token 以密文存储，安装命令需要明文，这里解密后填入（仅管理员可见）
	token, err := secret.Decrypt(node.TokenEnc)
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	// 所有值都进入 shell 命令，必须逐项使用 POSIX 单引号转义，避免
	// Host、token 或设置值中的特殊字符改变命令语义。
	command := fmt.Sprintf("NP_SERVER=%s NP_TOKEN=%s NP_NODE_ID=%s NP_ADDR=%s NP_HEARTBEAT=%s bash <(curl -fsSL %s)",
		shellQuote(panelURL), shellQuote(token), shellQuote(strconv.FormatUint(uint64(node.ID), 10)),
		shellQuote(addr), shellQuote(hbInterval()), shellQuote(scriptURL))
	c.JSON(200, gin.H{
		"node_id":    node.ID,
		"token":      token,
		"panel_url":  panelURL,
		"agent_addr": addr,
		"script_url": scriptURL,
		"command":    command,
	})
}

func validatePanelURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("panel URL must be an http(s) URL without user info")
	}
	return nil
}

// shellQuote quotes one argument for a POSIX shell command.
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

// hbInterval 读取控制面设置的心跳间隔(秒)，默认 30
func hbInterval() string {
	if v, err := store.GetSetting("agent_heartbeat_interval"); err == nil && v != "" {
		return v
	}
	return "30"
}

func UpdateNode(c *gin.Context) {
	id := c.Param("id")
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	var body struct {
		Name                *string  `json:"name"`
		Address             *string  `json:"address"`
		Region              *string  `json:"region"`
		City                *string  `json:"city"`
		Latitude            *float64 `json:"latitude"`
		Longitude           *float64 `json:"longitude"`
		Tags                *string  `json:"tags"`
		Enabled             *bool    `json:"enabled"`
		PortRange           *string  `json:"port_range"`
		MonthlyTrafficBytes *int64   `json:"monthly_traffic_bytes"`
		ExpiresAt           *string  `json:"expires_at"` // RFC3339；空串=清除（长期有效）
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	updates := map[string]interface{}{}
	if body.Name != nil {
		updates["name"] = *body.Name
	}
	if body.Address != nil {
		addr := strings.TrimSpace(*body.Address)
		if _, _, err := net.SplitHostPort(addr); err != nil {
			c.JSON(400, gin.H{"error": "节点地址格式不正确，请使用 host:port"})
			return
		}
		updates["address"] = addr
	}
	if body.Region != nil {
		updates["region"] = *body.Region
	}
	if body.City != nil {
		updates["city"] = *body.City
	}
	if body.Latitude != nil {
		updates["latitude"] = *body.Latitude
	}
	if body.Longitude != nil {
		updates["longitude"] = *body.Longitude
	}
	if body.Tags != nil {
		updates["tags"] = *body.Tags
	}
	if body.Enabled != nil {
		updates["enabled"] = *body.Enabled
		if !*body.Enabled {
			updates["status"] = "offline"
			updates["connectivity"] = "offline"
		}
	}
	if body.PortRange != nil {
		if !validPortRange(*body.PortRange) {
			c.JSON(400, gin.H{"error": "端口范围格式不正确（如 10000-20000,30000-40000）"})
			return
		}
		updates["port_range"] = strings.TrimSpace(*body.PortRange)
	}
	if body.MonthlyTrafficBytes != nil {
		v := *body.MonthlyTrafficBytes
		if v < 0 {
			v = 0 // 0 = 无限制，归一化负数
		}
		updates["monthly_traffic_bytes"] = v
	}
	if body.ExpiresAt != nil {
		if *body.ExpiresAt == "" {
			updates["expires_at"] = nil // 清除有效期
		} else {
			t, err := time.Parse(time.RFC3339, *body.ExpiresAt)
			if err != nil {
				c.JSON(400, gin.H{"error": "服务器有效期格式不正确"})
				return
			}
			updates["expires_at"] = t
		}
	}
	if err := store.DB.Model(&node).Updates(updates).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "node_update", "id", node.ID)
	c.JSON(200, gin.H{"ok": true})
}

func DeleteNode(c *gin.Context) {
	id := c.Param("id")
	// 事务内级联删除关联数据，避免孤儿记录
	err := store.DB.Transaction(func(tx *gorm.DB) error {
		var inboundIDs []uint
		if err := tx.Model(&model.Inbound{}).Where("node_id = ?", id).Pluck("id", &inboundIDs).Error; err != nil {
			return err
		}
		// clients 通过 inbound 间接归属，按节点下所有 inbound 删除
		if len(inboundIDs) > 0 {
			if err := tx.Where("inbound_id IN ?", inboundIDs).Delete(&model.Client{}).Error; err != nil {
				return err
			}
			for _, inboundID := range inboundIDs {
				if err := removeInboundFromSubscriptionFilters(tx, strconv.FormatUint(uint64(inboundID), 10)); err != nil {
					return err
				}
			}
		}
		if err := tx.Where("node_id = ?", id).Delete(&model.Inbound{}).Error; err != nil {
			return err
		}
		if err := tx.Where("node_id = ?", id).Delete(&model.ConfigVersion{}).Error; err != nil {
			return err
		}
		if err := tx.Where("node_id = ?", id).Delete(&model.TrafficStat{}).Error; err != nil {
			return err
		}
		if err := tx.Delete(&model.Node{}, id).Error; err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "node_delete", "id", id)
	c.JSON(200, gin.H{"ok": true})
}

// NodeTraffic 返回节点当月已用流量与上限（字节）；月流量上限 0 表示不限。
func NodeTraffic(c *gin.Context) {
	id := c.Param("id")
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	month := time.Now().UTC().Format("2006-01")
	var agg struct {
		Up   int64 `gorm:"column:up"`
		Down int64 `gorm:"column:down"`
	}
	store.DB.Model(&model.TrafficStat{}).
		Select("COALESCE(SUM(up_bytes),0) AS up, COALESCE(SUM(down_bytes),0) AS down").
		Where("node_id = ? AND date LIKE ?", node.ID, month+"%").Scan(&agg)
	c.JSON(200, gin.H{
		"node_id":     node.ID,
		"month":       month,
		"used_bytes":  agg.Up + agg.Down,
		"limit_bytes": node.MonthlyTrafficBytes,
	})
}

// validPortRange 严格校验端口范围格式：空串合法（用全局默认）；非空须为逗号分隔的
// "N" 或 "N-M"，每段端口 1-65535 且 lo<=hi。
func validPortRange(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return true
	}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		var lo, hi int
		if strings.Contains(part, "-") {
			ps := strings.SplitN(part, "-", 2)
			a, err1 := strconv.Atoi(ps[0])
			b, err2 := strconv.Atoi(ps[1])
			if err1 != nil || err2 != nil {
				return false
			}
			lo, hi = a, b
			if lo > hi {
				return false
			}
		} else {
			v, err := strconv.Atoi(part)
			if err != nil {
				return false
			}
			lo, hi = v, v
		}
		if lo < 1 || hi > 65535 {
			return false
		}
	}
	return true
}

// Heartbeat agent 上报状态
func Heartbeat(c *gin.Context) {
	id := c.Param("id")
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	if !node.Enabled {
		if err := store.DB.Model(&node).Updates(map[string]interface{}{"status": "offline", "connectivity": "offline"}).Error; err != nil {
			log.Printf("[heartbeat] mark disabled node=%s failed: %v", id, err)
		}
		c.JSON(403, gin.H{"error": "node disabled"})
		return
	}
	// 到期节点：拒绝心跳并停用，agent 端应停止服务
	if node.ExpiresAt != nil && !node.ExpiresAt.IsZero() && time.Now().After(*node.ExpiresAt) {
		if err := store.DB.Model(&model.Node{}).Where("id = ?", id).Updates(map[string]interface{}{
			"enabled":      false,
			"status":       "offline",
			"connectivity": "offline",
		}).Error; err != nil {
			log.Printf("[heartbeat] disable expired node=%s failed: %v", id, err)
		}
		c.JSON(403, gin.H{"error": "node expired", "expires_at": node.ExpiresAt.Format(time.RFC3339)})
		return
	}
	var body struct {
		AgentVersion      string  `json:"agent_version"`
		Cpu               float64 `json:"cpu"`
		Mem               float64 `json:"mem"`
		XrayRunning       bool    `json:"xray_running"`
		HeartbeatInterval int     `json:"heartbeat_interval"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	hb := body.HeartbeatInterval
	if hb < 5 || hb > 86400 {
		hb = 0 // 无效值不更新，保留原值
	}
	updates := map[string]interface{}{
		"status":         "online",
		"agent_version":  body.AgentVersion,
		"cpu":            body.Cpu,
		"mem":            body.Mem,
		"last_heartbeat": time.Now(),
	}
	if hb > 0 {
		updates["heartbeat_interval"] = hb
	}
	// 记录恢复前是否离线：用于「离线期间改了配置 → 恢复后自动重推」
	wasOffline := node.Status == "offline"
	if err := store.DB.Model(&model.Node{}).Where("id = ?", id).Updates(updates).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	// 节点从离线恢复：自动把当前(可能离线期间改动过的)配置重推一次，
	// 避免「面板改了但不生效」的困惑。后台 goroutine 执行，不阻塞心跳响应；
	// syncNode 自身有按节点互斥锁，不会与手动同步并发冲突。
	if wasOffline {
		if !enqueueRecoverySync(node) {
			log.Printf("[heartbeat] recovery sync queue full for node=%d", node.ID)
		}
	}
	// 响应中携带控制面配置的心跳间隔(秒)，agent 据此动态调整，无需重启
	want := 30
	if v, err := store.GetSetting("agent_heartbeat_interval"); err == nil && v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 5 && n <= 86400 {
			want = n
		}
	}
	c.JSON(200, gin.H{"ok": true, "heartbeat_interval": want})
}

// Traffic agent 上报按用户流量增量（已用 -reset 取得距上次采集的差值）。
// body: {"stats":[{"email":"<uuid>","up":N,"down":N}]}。email 即 xray 统计键（=client UUID），
// 按 uuid 解析 client/inbound/node，按天累加到 traffic_stats（唯一键已建复合唯一索引）。
//
// 校验与防篡改：
//   - 负数、超上限（maxTrafficReportPerItem）的单条记录直接丢弃
//   - client 必须归属于上报节点（uuid→client→inbound→node 归属校验），归属不到则记为该节点未归属流量
func Traffic(c *gin.Context) {
	id := c.Param("id")
	node, err := getNode(c, id)
	if err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	var body struct {
		Stats []struct {
			Email string `json:"email"` // xray 统计键，等于 client UUID
			Up    int64  `json:"up"`
			Down  int64  `json:"down"`
		} `json:"stats"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	date := time.Now().UTC().Format("2006-01-02")

	for _, s := range body.Stats {
		if s.Email == "" || s.Up < 0 || s.Down < 0 {
			continue
		}
		// 单条上限：按 60s 采集间隔 × 12Gbps 级别带宽估的宽松上限，防被攻破的 agent 灌入巨量虚增
		if s.Up > maxTrafficReportPerItem || s.Down > maxTrafficReportPerItem {
			log.Printf("[traffic] node=%d drop suspicious report email=%s up=%d down=%d", node.ID, s.Email, s.Up, s.Down)
			continue
		}
		clientID, inboundID, nodeID := uint(0), uint(0), node.ID
		var client model.Client
		if store.DB.Where("uuid = ?", s.Email).First(&client).Error == nil {
			var in model.Inbound
			if store.DB.First(&in, client.InboundID).Error == nil && in.NodeID == node.ID {
				// 仅当 client 归属于上报节点时才计入具体 client/inbound
				clientID = client.ID
				inboundID = client.InboundID
			}
		}
		row := model.TrafficStat{
			NodeID:    nodeID,
			InboundID: inboundID,
			ClientID:  clientID,
			Date:      date,
			UpBytes:   s.Up,
			DownBytes: s.Down,
		}
		if err := store.UpsertTrafficStat(store.DB, row); err != nil {
			log.Printf("[traffic] node=%d upsert failed: %v", node.ID, err)
		}
	}
	c.JSON(200, gin.H{"ok": true})
}
