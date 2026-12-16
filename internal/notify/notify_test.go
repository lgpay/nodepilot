package notify

import (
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
