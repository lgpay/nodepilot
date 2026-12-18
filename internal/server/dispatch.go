package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"nodepilot/internal/configgen"
	"nodepilot/internal/httputil"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"
	"nodepilot/internal/store"
)

// SyncNode 触发向节点 agent 下发配置（推模式）
func SyncNode(c *gin.Context) {
	id := c.Param("id")
	var node model.Node
	if err := store.DB.First(&node, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "node not found"})
		return
	}
	if !node.Enabled {
		c.JSON(400, gin.H{"error": "node disabled"})
		return
	}
	version, err := syncNode(node)
	if err != nil {
		c.JSON(502, gin.H{"error": "dispatch failed", "detail": err.Error()})
		return
	}
	slog.Info("audit", "action", "node_config_sync", "id", node.ID, "version", version)
	c.JSON(200, gin.H{"ok": true, "version": version})
}

// syncNode 生成配置并下发到节点 agent，返回新配置版本号（handler 与探测调度器共用）
// 同一节点的并发下发用互斥锁串行化，避免版本号竞争与 agent 端配置互相覆盖。
var syncNodeLocks sync.Map // nodeID -> *sync.Mutex

func syncNode(node model.Node) (int, error) {
	mu, _ := syncNodeLocks.LoadOrStore(node.ID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()

	var inbounds []model.Inbound
	if err := store.DB.Where("node_id = ?", node.ID).Find(&inbounds).Error; err != nil {
		return 0, fmt.Errorf("load inbounds: %w", err)
	}
	clientsByInbound := map[uint][]model.Client{}
	for i := range inbounds {
		if inbounds[i].RealityPrivateKey != "" {
			plain, err := decryptRealityKey(inbounds[i].RealityPrivateKey)
			if err != nil {
				return 0, fmt.Errorf("decrypt reality private key for inbound %d: %w", inbounds[i].ID, err)
			}
			inbounds[i].RealityPrivateKey = plain
		}
		var cls []model.Client
		if err := store.DB.Where("inbound_id = ?", inbounds[i].ID).Find(&cls).Error; err != nil {
			return 0, fmt.Errorf("load clients for inbound %d: %w", inbounds[i].ID, err)
		}
		clientsByInbound[inbounds[i].ID] = cls
	}

	jsonStr, err := configgen.BuildXrayConfig(node, inbounds, clientsByInbound)
	if err != nil {
		return 0, err
	}

	var maxVer int
	if result := store.DB.Model(&model.ConfigVersion{}).
		Where("node_id = ?", node.ID).
		Select("COALESCE(MAX(version),0)").Scan(&maxVer); result.Error != nil {
		return 0, fmt.Errorf("load config version: %w", result.Error)
	}
	version := maxVer + 1

	payload, err := json.Marshal(map[string]interface{}{
		"version":     version,
		"xray_config": json.RawMessage(jsonStr),
	})
	if err != nil {
		return 0, fmt.Errorf("marshal config payload: %w", err)
	}

	// 推送需携带明文 token（从密文解密），用于通过 agent 的 Bearer 校验
	token, err := secret.Decrypt(node.TokenEnc)
	if err != nil {
		cv := model.ConfigVersion{NodeID: node.ID, Version: version, ContentJSON: jsonStr, AppliedAt: time.Now(), Status: "failed", Error: "decrypt token failed"}
		if dbErr := store.DB.Create(&cv).Error; dbErr != nil {
			return 0, fmt.Errorf("record deployment failure: %w (original: %v)", dbErr, err)
		}
		return 0, err
	}

	url := agentURL(node.Address) + "/agent/v1/config"
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := httputil.AgentClient(15 * time.Second)
	resp, err := client.Do(req)
	cv := model.ConfigVersion{
		NodeID:      node.ID,
		Version:     version,
		ContentJSON: jsonStr,
		AppliedAt:   time.Now(),
	}
	if err != nil {
		cv.Status = "failed"
		cv.Error = err.Error()
		if dbErr := store.DB.Create(&cv).Error; dbErr != nil {
			return 0, fmt.Errorf("record deployment failure: %w (original: %v)", dbErr, err)
		}
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		cv.Status = "failed"
		cv.Error = string(b)
		if dbErr := store.DB.Create(&cv).Error; dbErr != nil {
			return 0, fmt.Errorf("record deployment failure: %w (original: agent rejected)", dbErr)
		}
		return 0, fmt.Errorf("agent rejected: %s", string(b))
	}
	cv.Status = "applied"
	if err := store.DB.Create(&cv).Error; err != nil {
		return 0, fmt.Errorf("record applied deployment: %w", err)
	}
	return version, nil
}

// ListConfigVersions 查看节点的配置下发历史
func ListConfigVersions(c *gin.Context) {
	id := c.Param("id")
	var versions []model.ConfigVersion
	store.DB.Where("node_id = ?", id).Order("version desc").Find(&versions)
	c.JSON(200, versions)
}

// agentURL 规范化节点 agent 地址：已有 scheme 则用，否则补 http://（MVP 演示用）
func agentURL(address string) string {
	if len(address) >= 4 && (address[:4] == "http") {
		return address
	}
	return "http://" + address
}

// agentPut 向节点 agent 发送 PUT 请求（Bearer 明文 token，由 TokenEnc 解密），返回响应体
func agentPut(node model.Node, path string, body interface{}) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	token, err := secret.Decrypt(node.TokenEnc)
	if err != nil {
		return nil, err
	}
	url := agentURL(node.Address) + path
	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	client := httputil.AgentClient(30 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return b, fmt.Errorf("agent rejected: %s", string(b))
	}
	return b, nil
}
