package server

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"
	"nodepilot/internal/store"
	"nodepilot/internal/taskqueue"
)

const (
	ctrlCertDir  = "/opt/nodepilot/certs" // 管理端 lego 签发产物目录
	legoBin      = "/usr/local/bin/lego"
	agentCertDir = "/opt/nodepilot-agent/certs"
)

// validCertDomain 严格校验域名格式（支持单层泛域名 *.example.com），防止 lego 参数注入或路径穿越。
func validCertDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	d := strings.TrimPrefix(domain, "*.")
	if strings.Contains(d, "*") {
		return false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

func agentCertPathsForDomain(domain string) (certPath, keyPath, caPath string) {
	dir := agentCertDir + "/" + sanitize(domain)
	return dir + "/fullchain.pem", dir + "/privkey.pem", dir + "/ca.pem"
}

// certSubDir 根据证书记录的 CertPath 推导 agent 端落盘子目录；
// 兼容旧版直接存放在 /opt/nodepilot-agent/certs/fullchain.pem 的记录（返回 ""）。
func certSubDir(cert model.Certificate) string {
	prefix := agentCertDir + "/"
	if strings.HasPrefix(cert.CertPath, prefix) {
		rest := strings.TrimPrefix(cert.CertPath, prefix)
		if idx := strings.Index(rest, "/"); idx > 0 {
			return rest[:idx]
		}
	}
	return ""
}

var certScheduler *taskqueue.Periodic

// ListCerts 列出全局证书
func ListCerts(c *gin.Context) {
	var certs []model.Certificate
	if err := store.DB.Order("id desc").Find(&certs).Error; err != nil {
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	c.JSON(200, certs)
}

// CreateCert 新建证书并发起签发 + 分发
func CreateCert(c *gin.Context) {
	var body struct {
		Domain     string `json:"domain"`
		CFEmail    string `json:"cf_email"`
		CFAPIToken string `json:"cf_api_token"`
		AutoRenew  *bool  `json:"auto_renew"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}
	body.Domain = strings.ToLower(strings.TrimSpace(body.Domain))
	if body.Domain == "" || body.CFAPIToken == "" {
		c.JSON(400, gin.H{"error": "domain and cf_api_token required"})
		return
	}
	if !validCertDomain(body.Domain) {
		c.JSON(400, gin.H{"error": "域名格式不正确（仅支持合法域名或单层泛域名，如 *.example.com）"})
		return
	}
	autoRenew := true
	if body.AutoRenew != nil {
		autoRenew = *body.AutoRenew
	}
	tokenEnc, err := secret.Encrypt(body.CFAPIToken)
	if err != nil {
		log.Printf("[cert] encrypt cf token failed: %v", err)
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	certPath, keyPath, caPath := agentCertPathsForDomain(body.Domain)
	cert := model.Certificate{
		Domain:     body.Domain,
		CFEmail:    body.CFEmail,
		CFTokenEnc: tokenEnc,
		AutoRenew:  autoRenew,
		Status:     "pending",
		CertPath:   certPath,
		KeyPath:    keyPath,
		CAPath:     caPath,
	}
	if err := store.DB.Create(&cert).Error; err != nil {
		log.Printf("[cert] create cert record failed: %v", err)
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	exp, err := issueCert(body.Domain, body.CFEmail, body.CFAPIToken)
	if err != nil {
		cert.Status = "failed"
		cert.LastError = err.Error()
		if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "failed", "last_error": err.Error()}).Error; dbErr != nil {
			log.Printf("[cert] persist failure status failed: %v", dbErr)
		}
		log.Printf("[cert] issue failed: %v", err)
		c.JSON(502, gin.H{"error": "证书签发失败，详见服务端日志", "id": cert.ID, "status": "failed"})
		return
	}
	if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "issued", "expires_at": exp, "last_error": ""}).Error; dbErr != nil {
		c.JSON(500, gin.H{"error": "证书已签发但状态保存失败"})
		return
	}
	cert.ExpiresAt = exp
	cert.Status = "issued"
	if err := distributeCert(cert); err != nil {
		log.Printf("[cert] distribute warning: %v", err)
	}
	slog.Info("audit", "action", "cert_create", "id", cert.ID, "domain", cert.Domain)
	c.JSON(200, cert)
}

// GetCert 证书详情
func GetCert(c *gin.Context) {
	id := c.Param("id")
	var cert model.Certificate
	if err := store.DB.First(&cert, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	c.JSON(200, cert)
}

// DeleteCert 删除证书记录
func DeleteCert(c *gin.Context) {
	id := c.Param("id")
	if err := store.DB.Delete(&model.Certificate{}, id).Error; err != nil {
		log.Printf("[cert] delete cert failed: %v", err)
		c.JSON(500, gin.H{"error": "internal error"})
		return
	}
	slog.Info("audit", "action", "cert_delete", "id", id)
	c.JSON(200, gin.H{"ok": true})
}

// RenewCert 重新签发并分发
func RenewCert(c *gin.Context) {
	id := c.Param("id")
	var cert model.Certificate
	if err := store.DB.First(&cert, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	token, err := secret.Decrypt(cert.CFTokenEnc)
	if err != nil || token == "" {
		c.JSON(500, gin.H{"error": "解密 CF token 失败"})
		return
	}
	exp, err := issueCert(cert.Domain, cert.CFEmail, token)
	if err != nil {
		if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "failed", "last_error": err.Error()}).Error; dbErr != nil {
			log.Printf("[cert] persist renewal failure status failed: %v", dbErr)
		}
		log.Printf("[cert] renew failed: %v", err)
		c.JSON(502, gin.H{"error": "证书续签失败，详见服务端日志"})
		return
	}
	if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "issued", "expires_at": exp, "last_error": ""}).Error; dbErr != nil {
		c.JSON(500, gin.H{"error": "证书已签发但状态保存失败"})
		return
	}
	if err := distributeCert(cert); err != nil {
		log.Printf("[cert] distribute warning: %v", err)
	}
	slog.Info("audit", "action", "cert_renew", "id", cert.ID, "domain", cert.Domain)
	c.JSON(200, gin.H{"ok": true, "expires_at": exp})
}

// DistributeCert 仅把已有证书重分发到所有节点（新增节点后有用）
func DistributeCert(c *gin.Context) {
	id := c.Param("id")
	var cert model.Certificate
	if err := store.DB.First(&cert, id).Error; err != nil {
		c.JSON(404, gin.H{"error": "not found"})
		return
	}
	if err := distributeCert(cert); err != nil {
		log.Printf("[cert] distribute failed: %v", err)
		c.JSON(500, gin.H{"error": "证书分发失败，详见服务端日志"})
		return
	}
	slog.Info("audit", "action", "cert_distribute", "id", cert.ID, "domain", cert.Domain)
	c.JSON(200, gin.H{"ok": true})
}

// issueCert 调用 lego 走 Cloudflare DNS-01 签发/续签泛域名证书，返回到期时间
func issueCert(domain, cfEmail, cfToken string) (time.Time, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !validCertDomain(domain) {
		return time.Time{}, fmt.Errorf("非法域名: %q", domain)
	}
	if _, err := exec.LookPath(legoBin); err != nil {
		return time.Time{}, fmt.Errorf("lego 未安装: %s（管理端需安装 lego）", legoBin)
	}
	base := filepath.Join(ctrlCertDir, "certificates", sanitize(domain)+".crt")
	// lego v5：始终用 `run`——证书不存在时签发，已存在且临近到期时自动续签；
	// 子命令参数（--dns/--domains/--key-type/--path/--accept-tos）必须放在 run 之后。
	// 邮箱无需传递（API Token 方式），lego 缺省使用 noemail@example.com 注册账户。
	args := []string{"run", "--dns", "cloudflare", "--domains", domain, "--key-type", "rsa2048", "--path", ctrlCertDir, "--accept-tos"}
	cmd := exec.Command(legoBin, args...)
	cmd.Env = append(os.Environ(), "CLOUDFLARE_DNS_API_TOKEN="+cfToken)
	cmd.Stdout = log.Writer()
	cmd.Stderr = log.Writer()
	if err := cmd.Run(); err != nil {
		return time.Time{}, fmt.Errorf("lego 执行失败: %v", err)
	}
	// 签发产物含私钥（lego 默认落盘权限偏宽），统一收紧为 0600
	_ = os.Chmod(base, 0600)
	_ = os.Chmod(strings.Replace(base, ".crt", ".key", 1), 0600)
	data, err := os.ReadFile(base)
	if err != nil {
		return time.Time{}, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return time.Time{}, fmt.Errorf("无法解析证书 PEM")
	}
	x, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, err
	}
	return x.NotAfter, nil
}

// distributeCert 读取管理端签发产物，推送到各在线节点并触发配置重载
func distributeCert(cert model.Certificate) error {
	base := filepath.Join(ctrlCertDir, "certificates", sanitize(cert.Domain))
	certPEM, err1 := os.ReadFile(base + ".crt")
	keyPEM, err2 := os.ReadFile(base + ".key")
	if err1 != nil || err2 != nil {
		return fmt.Errorf("读取签发产物失败: crt=%v key=%v", err1, err2)
	}
	caPEM, _ := os.ReadFile(base + ".issuer.crt")
	var nodes []model.Node
	if err := store.DB.Where("enabled = ?", true).Find(&nodes).Error; err != nil {
		return fmt.Errorf("load enabled nodes: %w", err)
	}
	subDir := certSubDir(cert)
	var lastErr error
	for _, n := range nodes {
		_, err := agentPut(n, "/agent/v1/cert", map[string]string{
			"sub_dir":  subDir,
			"cert_pem": string(certPEM),
			"key_pem":  string(keyPEM),
			"ca_pem":   string(caPEM),
		})
		if err != nil {
			log.Printf("[cert] 分发到节点 %d 失败: %v", n.ID, err)
			lastErr = err
			continue
		}
		if _, err := syncNode(n); err != nil {
			log.Printf("[cert] 节点 %d 配置重载失败: %v", n.ID, err)
		}
	}
	return lastErr
}

// sanitize 与 lego 的证书文件名处理保持一致（通配符 * -> _）
// 例：*.seew.tk -> _.seew.tk
func sanitize(domain string) string {
	return strings.ReplaceAll(domain, "*", "_")
}

// StartCertRenewScheduler 定时检查临近过期的证书并自动续签+重分发
func StartCertRenewScheduler() {
	certScheduler = taskqueue.NewPeriodic(1, 1, 24*time.Hour, false, renewDueCerts)
}

func stopCertRenewScheduler() {
	if certScheduler != nil {
		certScheduler.Stop()
	}
}

func renewDueCerts() {
	var certs []model.Certificate
	if err := store.DB.Where("auto_renew = ? AND status = ?", true, "issued").Find(&certs).Error; err != nil {
		log.Printf("[cert] load renewal candidates failed: %v", err)
		return
	}
	threshold := time.Now().Add(30 * 24 * time.Hour)
	for _, cert := range certs {
		if !cert.ExpiresAt.IsZero() && cert.ExpiresAt.Before(threshold) {
			token, err := secret.Decrypt(cert.CFTokenEnc)
			if err != nil || token == "" {
				log.Printf("[cert] 节点证书 #%d 续签跳过：token 解密失败", cert.ID)
				continue
			}
			exp, err := issueCert(cert.Domain, cert.CFEmail, token)
			if err != nil {
				log.Printf("[cert] 证书 #%d 续签失败: %v", cert.ID, err)
				if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "failed", "last_error": err.Error()}).Error; dbErr != nil {
					log.Printf("[cert] persist renewal failure status failed: %v", dbErr)
				}
				continue
			}
			if dbErr := store.DB.Model(&cert).Updates(map[string]interface{}{"status": "issued", "expires_at": exp, "last_error": ""}).Error; dbErr != nil {
				log.Printf("[cert] persist renewal success failed: %v", dbErr)
				continue
			}
			if err := distributeCert(cert); err != nil {
				log.Printf("[cert] 证书 #%d 续签后分发警告: %v", cert.ID, err)
			}
			log.Printf("[cert] 证书 #%d 续签成功，新到期 %s", cert.ID, exp.Format(time.RFC3339))
		}
	}
}
