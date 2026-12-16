// Package httputil 提供管理端与 agent 共用的 HTTP 客户端构造，
// 统一管理 TLS 校验开关（config.AgentTLSVerify），并复用共享 Transport 连接池。
package httputil

import (
	"crypto/tls"
	"net/http"
	"sync"
	"time"

	"nodepilot/internal/config"
)

var (
	transportOnce     sync.Once
	verifiedTransport *http.Transport
	insecureTransport *http.Transport
)

func initTransports() {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	verifiedTransport = base.Clone()
	verifiedTransport.MaxIdleConns = 100
	verifiedTransport.MaxIdleConnsPerHost = 10
	verifiedTransport.IdleConnTimeout = 90 * time.Second

	insecureTransport = verifiedTransport.Clone()
	insecureTransport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
}

// AgentClient 返回带超时的 HTTP 客户端，复用包级共享 Transport 以支持连接池复用并避免连接泄漏。
// 当 config.AgentTLSVerify 为 false（需显式配置）时跳过对端证书校验；
// 默认使用系统根证书池做正常校验。
func AgentClient(timeout time.Duration) *http.Client {
	transportOnce.Do(initTransports)
	tr := verifiedTransport
	if !config.AgentTLSVerify {
		tr = insecureTransport
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}
