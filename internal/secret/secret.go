// Package secret 提供基于 AES-GCM 的对称加密，用于加密存储敏感字段（如 Cloudflare API Token）。
// master key 取自环境变量 NP_MASTER_KEY，缺省为开发占位（生产务必通过环境变量注入）。
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"nodepilot/internal/config"
)

// EncryptedPrefix 显式密文前缀，便于区分明文与已加密字段，避免密钥失配时被误判为明文二次加密。
const EncryptedPrefix = "enc:v1:"

// IsEncrypted 判断字符串是否带有显式密文前缀。
func IsEncrypted(s string) bool {
	return strings.HasPrefix(s, EncryptedPrefix)
}

// EncryptPrefixed 加密明文并附加 EncryptedPrefix。空串原样返回。
func EncryptPrefixed(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	ct, err := Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return EncryptedPrefix + ct, nil
}

// DecryptPrefixed 解密带或不带 EncryptedPrefix 的密文。
func DecryptPrefixed(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	return Decrypt(strings.TrimPrefix(ciphertext, EncryptedPrefix))
}

// key 取 config.MasterKey（环境变量或持久化密钥文件），不再硬编码 dev 占位串。
func key() []byte { return config.MasterKey }

// Encrypt 明文加密为 base64 密文
func Encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(key())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt base64 密文解密为明文
func Decrypt(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := data[:ns], data[ns:]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}
