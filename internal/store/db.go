package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log"
	"strings"
	"time"

	"nodepilot/internal/auth"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// DB 全局数据库连接（MVP 单管理端 SQLite）
var DB *gorm.DB

// Init 打开 SQLite 并自动建表
func Init(dbPath string) error {
	// WAL 模式提升并发读写能力；busy_timeout 避免写锁等待立即报错；
	// foreign_keys=on 使外键约束（如级联删除）生效。
	// 使用纯 Go 驱动(glebarez/modernc),DSN 参数用 _pragma 格式;CGO_ENABLED=0 静态编译,无 GLIBC 依赖。
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		return err
	}
	// SQLite 单写者模型：限制最大连接数为 1，避免高并发写入下锁争用与 SQLITE_BUSY
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	DB = db
	if err := db.AutoMigrate(
		&model.Admin{},
		&model.Node{},
		&model.Inbound{},
		&model.Client{},
		&model.ConfigVersion{},
		&model.Certificate{},
		&model.SubscriptionGroup{},
		&model.Setting{},
		&model.TrafficStat{},
		&model.NotificationChannel{},
	); err != nil {
		return err
	}
	// 默认端口范围
	if _, err := GetSetting("default_port_range"); err != nil {
		_ = SetSetting("default_port_range", "10000-65535")
	}
	// 旧版明文 token 迁移到 hash+enc（幂等，可重复执行）
	migrateNodeTokens()
	// 旧版明文订阅 token 迁移为 AES 密文（幂等）
	migrateSubscriptionTokens()
	// 旧版明文通知渠道配置迁移为 AES 密文（幂等）
	migrateNotifierConfigs()
	// 旧版明文 REALITY 私钥迁移为 AES 密文（幂等）
	migrateRealityPrivateKeys()
	return nil
}

// GetSetting 读取配置项，未找到返回错误
func GetSetting(key string) (string, error) {
	var s model.Setting
	if err := DB.First(&s, "key = ?", key).Error; err != nil {
		return "", err
	}
	return s.Value, nil
}

// SetSetting 写入/更新配置项
func SetSetting(key, value string) error {
	var s model.Setting
	err := DB.First(&s, "key = ?", key).Error
	if err != nil {
		s.Key = key
		s.Value = value
		return DB.Create(&s).Error
	}
	s.Value = value
	return DB.Model(&s).Update("value", value).Error
}

// InitAdmin 首次启动初始化管理员（表为空时写入随机密码账号，强制首次登录修改）。
// 返回生成的明文密码（仅此一次），调用方负责打印给运维；数据库仅存哈希与 MustChangePwd 标志。
func InitAdmin(username string) (string, error) {
	var c int64
	if err := DB.Model(&model.Admin{}).Count(&c).Error; err != nil {
		return "", err
	}
	if c > 0 {
		return "", nil
	}
	// 生成 18 字节随机密码（hex 36 字符），足够熵且便于抄录
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	password := hex.EncodeToString(buf)
	hash, err := auth.HashPassword(password)
	if err != nil {
		return "", err
	}
	if err := DB.Create(&model.Admin{
		Username:      username,
		PasswordHash:  hash,
		MustChangePwd: true,
	}).Error; err != nil {
		return "", err
	}
	log.Printf("[store] 初始化管理员 '%s'，已生成随机密码（请尽快登录修改）", username)
	return password, nil
}

// migrateNodeTokens 将历史明文 token 列迁移为 TokenHash + TokenEnc。
// 兼容 v0.1.0 之前直接存明文的库；新库无 token 列数据，本函数为空操作。
func migrateNodeTokens() {
	type legacy struct {
		ID    uint
		Token string
	}
	var rows []legacy
	// token 列可能不存在（全新库），忽略报错。
	if err := DB.Raw("SELECT id, token FROM nodes WHERE token IS NOT NULL AND token <> '' AND (token_hash IS NULL OR token_hash = '')").Scan(&rows).Error; err != nil {
		return
	}
	for _, r := range rows {
		enc, err := secret.Encrypt(r.Token)
		if err != nil {
			log.Printf("[store] 节点 #%d token 加密失败，跳过迁移: %v", r.ID, err)
			continue
		}
		if err := DB.Model(&model.Node{}).Where("id = ?", r.ID).Updates(map[string]interface{}{
			"token_hash": auth.TokenHash(r.Token),
			"token_enc":  enc,
			"token":      "",
		}).Error; err != nil {
			log.Printf("[store] 节点 #%d token 迁移失败: %v", r.ID, err)
		}
	}
}

// isLegacyHexToken 判断是否为历史明文 hex token（避免密钥不匹配时把密文误当明文二次加密）。
func isLegacyHexToken(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// migrateSubscriptionTokens 将历史明文订阅 token 迁移为带前缀的 AES 密文。
// 兼容旧库：
//   - 已带 enc:v1: 前缀：跳过
//   - 不带前缀但可正常解密：仅补上 enc:v1: 前缀，不重复加密
//   - 解密失败：仅当确认为 64 位小写 hex 明文 token 时才加密；否则视为密钥不匹配，严禁二次加密破坏数据
func migrateSubscriptionTokens() {
	var groups []model.SubscriptionGroup
	if err := DB.Find(&groups).Error; err != nil {
		return
	}
	for _, g := range groups {
		if g.Token == "" || secret.IsEncrypted(g.Token) {
			continue
		}
		if _, err := secret.Decrypt(g.Token); err == nil {
			_ = DB.Model(&model.SubscriptionGroup{}).Where("id = ?", g.ID).Update("token", secret.EncryptedPrefix+g.Token).Error
			continue
		}
		if !isLegacyHexToken(g.Token) {
			log.Printf("[store] 订阅 #%d token 无法解密且非明文 hex，跳过迁移（请检查 NP_MASTER_KEY 是否一致）", g.ID)
			continue
		}
		enc, err := secret.EncryptPrefixed(g.Token)
		if err != nil {
			log.Printf("[store] 订阅 #%d token 加密失败，跳过迁移: %v", g.ID, err)
			continue
		}
		if err := DB.Model(&model.SubscriptionGroup{}).Where("id = ?", g.ID).Update("token", enc).Error; err != nil {
			log.Printf("[store] 订阅 #%d token 迁移失败: %v", g.ID, err)
		}
	}
}

// migrateNotifierConfigs 将历史明文 JSON 通知渠道配置加密存储（幂等）。
func migrateNotifierConfigs() {
	var chs []model.NotificationChannel
	if err := DB.Find(&chs).Error; err != nil {
		return
	}
	for _, ch := range chs {
		trimmed := strings.TrimSpace(ch.Config)
		if trimmed == "" || secret.IsEncrypted(trimmed) {
			continue
		}
		if !json.Valid([]byte(trimmed)) {
			log.Printf("[store] 通知渠道 #%d config 非明文 JSON 且无加密前缀，跳过迁移", ch.ID)
			continue
		}
		enc, err := secret.EncryptPrefixed(trimmed)
		if err != nil {
			log.Printf("[store] 通知渠道 #%d config 加密失败，跳过迁移: %v", ch.ID, err)
			continue
		}
		if err := DB.Model(&model.NotificationChannel{}).Where("id = ?", ch.ID).Update("config", enc).Error; err != nil {
			log.Printf("[store] 通知渠道 #%d config 迁移失败: %v", ch.ID, err)
		}
	}
}

// isPlainRealityPrivateKey 判断是否为未加密的 32 字节 X25519 私钥（base64url 无填充，43 字符）。
func isPlainRealityPrivateKey(s string) bool {
	if len(s) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) == 32
}

// migrateRealityPrivateKeys 将历史明文 REALITY 私钥加密存储（幂等）。
func migrateRealityPrivateKeys() {
	var inbounds []model.Inbound
	if err := DB.Where("reality_private_key IS NOT NULL AND reality_private_key <> ''").Find(&inbounds).Error; err != nil {
		return
	}
	for _, in := range inbounds {
		if secret.IsEncrypted(in.RealityPrivateKey) {
			continue
		}
		if !isPlainRealityPrivateKey(in.RealityPrivateKey) {
			log.Printf("[store] 入站 #%d REALITY 私钥格式非明文 X25519 且无加密前缀，跳过迁移", in.ID)
			continue
		}
		enc, err := secret.EncryptPrefixed(in.RealityPrivateKey)
		if err != nil {
			log.Printf("[store] 入站 #%d REALITY 私钥加密失败，跳过迁移: %v", in.ID, err)
			continue
		}
		if err := DB.Model(&model.Inbound{}).Where("id = ?", in.ID).Update("reality_private_key", enc).Error; err != nil {
			log.Printf("[store] 入站 #%d REALITY 私钥迁移失败: %v", in.ID, err)
		}
	}
}

// UpsertTrafficStat 按天累加上报流量（复合唯一键 node+inbound+client+date，冲突则增量累加）。
// db 参数便于测试注入内存库；生产调用传全局 DB。
func UpsertTrafficStat(db *gorm.DB, stat model.TrafficStat) error {
	return db.Clauses(clause.OnConflict{
		Columns: []clause.Column{
			{Name: "node_id"}, {Name: "inbound_id"}, {Name: "client_id"}, {Name: "date"},
		},
		DoUpdates: clause.Assignments(map[string]interface{}{
			"up_bytes":   gorm.Expr("up_bytes + ?", stat.UpBytes),
			"down_bytes": gorm.Expr("down_bytes + ?", stat.DownBytes),
		}),
	}).Create(&stat).Error
}

// Now 便于统一时间来源
func Now() time.Time { return time.Now() }
