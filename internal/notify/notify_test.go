package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"nodepilot/internal/config"
	"nodepilot/internal/model"
	"nodepilot/internal/secret"
)

func TestRedactURL(t *testing.T) {
	cases := []struct {
		in      string
		mustNot []string
	}{
		{
			in:      "https://api.telegram.org/bot123456:SECRET_TOKEN/sendMessage",
			mustNot: []string{"123456:SECRET_TOKEN"},
		},
		{
			in:      "https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid=ww123&corpsecret=TOPSECRET",
			mustNot: []string{"TOPSECRET", "ww123"},
		},
		{
			in:      "https://qyapi.weixin.qq.com/cgi-bin/message/send?access_token=ACCESS_XYZ",
			mustNot: []string{"ACCESS_XYZ"},
		},
	}
	for _, tc := range cases {
		got := redactURL(tc.in)
		for _, bad := range tc.mustNot {
			if strings.Contains(got, bad) {
				t.Fatalf("redactURL(%q) leaked %q in %q", tc.in, bad, got)
			}
		}
	}
}

func TestBuildSenderDecryptsEncryptedConfig(t *testing.T) {
	config.Init(filepath.Join(t.TempDir(), "notify.db"))
	enc, err := secret.EncryptPrefixed(`{"bot_token":"123:abc","chat_id":"999"}`)
	if err != nil {
		t.Fatal(err)
	}
	s, err := BuildSender(model.NotificationChannel{
		Type:   "tg",
		Config: enc,
	})
	if err != nil {
		t.Fatalf("BuildSender failed on encrypted config: %v", err)
	}
	tg, ok := s.(*TGSender)
	if !ok || tg.cfg.BotToken != "123:abc" || tg.cfg.ChatID != "999" {
		t.Fatalf("unexpected sender: %#v", s)
	}
}

func TestFeishuSenderTokenCacheAndSend(t *testing.T) {
	config.Init(filepath.Join(t.TempDir(), "feishu.db"))

	tokenCalls := 0
	sendCalls := 0
	var gotAuth, gotReceiveIDType, gotReceiveID, gotText string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			tokenCalls++
			var req struct {
				AppID     string `json:"app_id"`
				AppSecret string `json:"app_secret"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.AppID != "cli_test" || req.AppSecret != "sec_test" {
				t.Errorf("unexpected token req: %#v", req)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"code":                0,
				"msg":                 "ok",
				"tenant_access_token": "t-mock-token",
				"expire":              7200,
			})
		case "/open-apis/im/v1/messages":
			sendCalls++
			gotAuth = r.Header.Get("Authorization")
			gotReceiveIDType = r.URL.Query().Get("receive_id_type")
			var req struct {
				ReceiveID string `json:"receive_id"`
				MsgType   string `json:"msg_type"`
				Content   string `json:"content"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotReceiveID = req.ReceiveID
			var content map[string]string
			_ = json.Unmarshal([]byte(req.Content), &content)
			gotText = content["text"]
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"code": 0, "msg": "success"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origBase := feishuBaseURL
	feishuBaseURL = srv.URL
	feishuTokenMu.Lock()
	feishuTokenCache = map[string]wecomTokenEntry{}
	feishuTokenMu.Unlock()
	defer func() { feishuBaseURL = origBase }()

	enc, err := secret.EncryptPrefixed(`{"app_id":"cli_test","app_secret":"sec_test","receive_id_type":"open_id","receive_id":"ou_123"}`)
	if err != nil {
		t.Fatal(err)
	}
	s, err := BuildSender(model.NotificationChannel{Type: "feishu", Config: enc})
	if err != nil {
		t.Fatalf("BuildSender(feishu): %v", err)
	}
	if err := s.Send("告警标题", "告警正文"); err != nil {
		t.Fatalf("Send 1: %v", err)
	}
	if err := s.Send("告警标题2", "告警正文2"); err != nil {
		t.Fatalf("Send 2: %v", err)
	}
	if tokenCalls != 1 {
		t.Fatalf("expected 1 cached token call, got %d", tokenCalls)
	}
	if sendCalls != 2 {
		t.Fatalf("expected 2 send calls, got %d", sendCalls)
	}
	if gotAuth != "Bearer t-mock-token" || gotReceiveIDType != "open_id" || gotReceiveID != "ou_123" || gotText != "告警标题2\n告警正文2" {
		t.Fatalf("unexpected send payload: auth=%q idType=%q id=%q text=%q", gotAuth, gotReceiveIDType, gotReceiveID, gotText)
	}
}
