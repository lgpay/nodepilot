package agent

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
)

var (
	certDir  = "/opt/nodepilot-agent/certs"
	certFile = "fullchain.pem"
	keyFile  = "privkey.pem"
	caFile   = "ca.pem"
)

// SetCertDir 设置 agent 本地证书目录
func SetCertDir(dir string) {
	if dir != "" {
		certDir = dir
	}
}

func isSafeCertSubDir(sub string) bool {
	if sub == "" {
		return true
	}
	if sub == "." || sub == ".." || strings.Contains(sub, "..") {
		return false
	}
	for _, r := range sub {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func targetCertDir(subDir string) (string, error) {
	if !isSafeCertSubDir(subDir) {
		return "", fmt.Errorf("invalid cert sub_dir: %q", subDir)
	}
	if subDir == "" {
		return certDir, nil
	}
	return filepath.Join(certDir, subDir), nil
}

// ReceiveCert 将管理端下发的证书内容写入本地文件（证书私钥仅存节点本地）。
// subDir 非空时按子目录隔离存放，避免多域名证书互相覆盖；为空时兼容旧版根目录落盘。
func ReceiveCert(subDir, certPEM, keyPEM, caPEM string) error {
	dir, err := targetCertDir(subDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, certFile), []byte(certPEM), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte(keyPEM), 0600); err != nil {
		return err
	}
	if caPEM != "" {
		if err := os.WriteFile(filepath.Join(dir, caFile), []byte(caPEM), 0600); err != nil {
			return err
		}
	}
	log.Printf("[agent] certificate written to %s", dir)
	return nil
}

// CertPaths 返回 agent 本地证书文件路径（供状态展示）
func CertPaths(subDir string) map[string]string {
	dir := certDir
	if subDir != "" && isSafeCertSubDir(subDir) {
		dir = filepath.Join(certDir, subDir)
	}
	return map[string]string{
		"cert": filepath.Join(dir, certFile),
		"key":  filepath.Join(dir, keyFile),
		"ca":   filepath.Join(dir, caFile),
	}
}
