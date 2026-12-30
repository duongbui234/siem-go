//go:build integration

package siemctl_test

import (
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// TestSiemctl_FeedEnableSwitchesRules: bật một danh sách chuyển luật đang "chỉ ghi nhận" dùng bảng của nó sang cảnh báo,
// mỗi luật một dòng rule.mode cạnh dòng feed.enable; "-alert=false" thì luật giữ nguyên.
func TestSiemctl_FeedEnableSwitchesRules(t *testing.T) {
	t.Parallel()
	b := newAuditBench(t)
	data, err := shipped.Rules.ReadFile("rules/ket-noi-ip-xau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rule, err := detect.Parse("ket-noi-ip-xau.yaml", data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(t.Context(), b.conn, func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, []detect.Rule{rule})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	mode := func() (m string) {
		t.Helper()
		if err := b.conn.QueryRow(t.Context(), "SELECT mode FROM siem.rules WHERE rule_id = 'ket-noi-ip-xau'").Scan(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	no := siemctl.Stdin{}

	b.run(t, "feed enable", no, nil, 0, false, strings.Fields("feed enable spamhaus_drop -accept-terms -alert=false"),
		"feed.enable spamhaus_drop")
	if got := mode(); got != "record" {
		t.Fatalf("-alert=false mà luật sang %s", got)
	}
	b.run(t, "feed enable", no, nil, 0, false, strings.Fields("feed enable spamhaus_dropv6 -accept-terms"),
		"rule.mode ket-noi-ip-xau", "feed.enable spamhaus_dropv6")
	if got := mode(); got != "alert" {
		t.Errorf("luật ở %s, muốn alert", got)
	}
}
