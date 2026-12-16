package server

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"nodepilot/internal/model"
	"nodepilot/internal/notify"
	"nodepilot/internal/secret"
	"nodepilot/internal/store"
)

// ---- 通知渠道 CRUD ----

const notifierSecretMask = "******"

var notifierSecretFields = []string{"smtp_pass", "corpsecret", "app_secret", "bot_token"}

func isValidNotifierType(t string) bool {
	return t == "email" || t == "wecom" || t == "feishu" || t == "tg"
}

// decryptNotifierConfig 透明解密存储的通知渠道配置（兼容历史明文 JSON）。
func decryptNotifierConfig(stored string) (string, error) {
	if secret.IsEncrypted(stored) {
		return secret.DecryptPrefixed(stored)
	}
	return stored, nil
}

// maskNotifierConfig 对返回给前端的通知配置中的敏感凭据字段脱敏。
func maskNotifierConfig(stored string) string {
	plain, err := decryptNotifierConfig(stored)
	if err != nil || strings.TrimSpace(plain) == "" {
		return ""
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(plain), &m); err != nil {
		return "{}"
	}
	for _, k := range notifierSecretFields {
		if v, ok := m[k].(string); ok && v != "" {
			m[k] = notifierSecretMask
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "{}"
	}
	return string(b)
}

// mergeAndEncryptNotifierConfig 合并更新配置（若敏感字段为占位掩码则沿用旧值）并 AES-GCM 加密。
func mergeAndEncryptNotifierConfig(incoming, existingStored string) (string, error) {
	if strings.TrimSpace(incoming) == "" {
		return "", nil
	}
	var next map[string]interface{}
	if err := json.Unmarshal([]byte(incoming), &next); err != nil {
		return "", fmt.Errorf("config 必须是合法 JSON")
	}
	if existingStored != "" {
		if oldPlain, err := decryptNotifierConfig(existingStored); err == nil && oldPlain != "" {
			var prev map[string]interface{}
			if json.Unmarshal([]byte(oldPlain), &prev) == nil {
				for _, k := range notifierSecretFields {
					if v, ok := next[k].(string); ok && v == notifierSecretMask {
						if oldV, ok := prev[k]; ok {
							next[k] = oldV
						}
					}
				}
			}
		}
	}
	plainBytes, err := json.Marshal(next)
	if err != nil {
		return "", err
	}
	return secret.EncryptPrefixed(string(plainBytes))
}

// validateNotifyEvents 校验订阅事件 JSON 数组（空=全部），返回规范化后的存储值
func validateNotifyEvents(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	var list []string
	if err := json.Unmarshal([]byte(s), &list); err != nil {
		return "", fmt.Errorf("events 必须是 JSON 数组")
	}
	for _, e := range list {
		if !notify.IsValidEvent(e) {
			return "", fmt.Errorf("未知通知事件: %s", e)
		}
	}
	return s, nil
}

func ListNotifiers(c *gin.Context) {
	var chs []model.NotificationChannel
	if err := store.DB.Order("id").Find(&chs).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	for i := range chs {
		chs[i].Config = maskNotifierConfig(chs[i].Config)
	}
	c.JSON(http.StatusOK, chs)
}

func CreateNotifier(c *gin.Context) {
	var body struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
		Config  string `json:"config"`
		Events  string `json:"events"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if !isValidNotifierType(body.Type) {
		c.JSON(400, gin.H{"error": "type 必须为 email / wecom / feishu / tg"})
		return
	}
	ev, err := validateNotifyEvents(body.Events)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	encCfg, err := mergeAndEncryptNotifierConfig(body.Config, "")
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	ch := model.NotificationChannel{
		Type:    body.Type,
		Name:    body.Name,
		Enabled: body.Enabled,
		Config:  encCfg,
		Events:  ev,
	}
	if err := store.DB.Create(&ch).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "notifier_create", "id", ch.ID, "type", ch.Type, "name", ch.Name)
	ch.Config = maskNotifierConfig(ch.Config)
	c.JSON(201, ch)
}

func GetNotifier(c *gin.Context) {
	var ch model.NotificationChannel
	if err := store.DB.First(&ch, c.Param("id")).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	ch.Config = maskNotifierConfig(ch.Config)
	c.JSON(200, ch)
}

func UpdateNotifier(c *gin.Context) {
	var ch model.NotificationChannel
	if err := store.DB.First(&ch, c.Param("id")).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	var body struct {
		Name    *string `json:"name"`
		Enabled *bool   `json:"enabled"`
		Config  *string `json:"config"`
		Type    *string `json:"type"`
		Events  *string `json:"events"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	updates := map[string]interface{}{}
	if body.Name != nil {
		updates["name"] = *body.Name
	}
	if body.Enabled != nil {
		updates["enabled"] = *body.Enabled
	}
	if body.Config != nil {
		encCfg, err := mergeAndEncryptNotifierConfig(*body.Config, ch.Config)
		if err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		updates["config"] = encCfg
	}
	if body.Type != nil {
		if !isValidNotifierType(*body.Type) {
			c.JSON(400, gin.H{"error": "type 必须为 email / wecom / feishu / tg"})
			return
		}
		updates["type"] = *body.Type
	}
	if body.Events != nil {
		ev, err := validateNotifyEvents(*body.Events)
		if err != nil {
			c.JSON(400, gin.H{"error": err.Error()})
			return
		}
		updates["events"] = ev
	}
	if err := store.DB.Model(&ch).Updates(updates).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "notifier_update", "id", ch.ID)
	c.JSON(200, gin.H{"ok": true})
}

func DeleteNotifier(c *gin.Context) {
	if err := store.DB.Delete(&model.NotificationChannel{}, c.Param("id")).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "notifier_delete", "id", c.Param("id"))
	c.JSON(200, gin.H{"ok": true})
}

// TestNotifier 用当前配置立即发一条测试消息，返回发送结果（失败含原因）
func TestNotifier(c *gin.Context) {
	var ch model.NotificationChannel
	if err := store.DB.First(&ch, c.Param("id")).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	s, err := notify.BuildSender(ch)
	if err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	if err := s.Send("NodePilot 测试通知", "这是一条来自 NodePilot 的测试消息，若收到说明渠道配置正确。"); err != nil {
		c.JSON(200, gin.H{"ok": false, "error": err.Error()})
		return
	}
	c.JSON(200, gin.H{"ok": true})
}
