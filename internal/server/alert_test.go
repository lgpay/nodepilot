package server

import (
	"path/filepath"
	"testing"
	"time"

	"nodepilot/internal/config"
	"nodepilot/internal/model"
	"nodepilot/internal/store"
)

func initAlertTestDB(t *testing.T) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "alert.db")
	config.Init(dbPath)
	if err := store.Init(dbPath); err != nil {
		t.Fatalf("store.Init: %v", err)
	}
	t.Cleanup(func() {
		// 先等待异步部署/恢复同步队列完全清空，再关闭数据库，避免后台 goroutine 与下一个测试的 store.Init 产生数据竞争。
		deploymentQueue.WaitIdle()
		if sqlDB, err := store.DB.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	alertMu.Lock()
	alerted = map[string]bool{}
	alertMu.Unlock()
}

func TestCheckTrafficLimitDisablesClient(t *testing.T) {
	initAlertTestDB(t)
	node := model.Node{Name: "n1", Address: "127.0.0.1:1", Enabled: false}
	if err := store.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	in := model.Inbound{NodeID: node.ID, Protocol: "vmess", Port: 10001, Enabled: true}
	if err := store.DB.Create(&in).Error; err != nil {
		t.Fatal(err)
	}
	cl := model.Client{InboundID: in.ID, UUID: "11111111-1111-4111-8111-111111111111", TrafficLimitBytes: 100, Enabled: true}
	if err := store.DB.Create(&cl).Error; err != nil {
		t.Fatal(err)
	}
	stat := model.TrafficStat{
		NodeID: node.ID, InboundID: in.ID, ClientID: cl.ID,
		Date: time.Now().UTC().Format("2006-01-02"), UpBytes: 60, DownBytes: 60,
	}
	if err := store.DB.Create(&stat).Error; err != nil {
		t.Fatal(err)
	}

	checkTrafficLimit()

	var got model.Client
	if err := store.DB.First(&got, cl.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Enabled {
		t.Fatalf("expected over-limit client to be disabled")
	}
}

func TestCheckExpiryDisablesClient(t *testing.T) {
	initAlertTestDB(t)
	node := model.Node{Name: "n2", Address: "127.0.0.1:2", Enabled: false}
	if err := store.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	in := model.Inbound{NodeID: node.ID, Protocol: "vless", Port: 10002, Enabled: true}
	if err := store.DB.Create(&in).Error; err != nil {
		t.Fatal(err)
	}
	cl := model.Client{
		InboundID: in.ID, UUID: "22222222-2222-4222-8222-222222222222",
		ExpireTime: time.Now().Add(-time.Hour), Enabled: true,
	}
	if err := store.DB.Create(&cl).Error; err != nil {
		t.Fatal(err)
	}

	checkExpiry()

	var got model.Client
	if err := store.DB.First(&got, cl.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Enabled {
		t.Fatalf("expected expired client to be disabled")
	}
}

func TestCheckNodeMonthlyTrafficMarksOffline(t *testing.T) {
	initAlertTestDB(t)
	node := model.Node{
		Name: "n3", Address: "127.0.0.1:3", Enabled: true,
		Status: "online", Connectivity: "ok", MonthlyTrafficBytes: 1000,
	}
	if err := store.DB.Create(&node).Error; err != nil {
		t.Fatal(err)
	}
	stat := model.TrafficStat{
		NodeID: node.ID, InboundID: 0, ClientID: 0,
		Date: time.Now().UTC().Format("2006-01-02"), UpBytes: 500, DownBytes: 600,
	}
	if err := store.DB.Create(&stat).Error; err != nil {
		t.Fatal(err)
	}

	checkNodeMonthlyTraffic()

	var got model.Node
	if err := store.DB.First(&got, node.ID).Error; err != nil {
		t.Fatal(err)
	}
	if got.Enabled || got.Status != "offline" || got.Connectivity != "offline" {
		t.Fatalf("expected exhausted node to be disabled+offline, got enabled=%v status=%s conn=%s",
			got.Enabled, got.Status, got.Connectivity)
	}
}
