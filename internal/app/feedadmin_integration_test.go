//go:build integration

package app

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/web"
)

// TestFeedAdmin_T13: trang quản trị bật, tắt và đặt khoá bằng đúng quyền của siem_api; bật thì luật dùng danh sách sang
// cảnh báo, mỗi việc có dòng kiểm toán, khoá được niêm và không đọc lại được.
func TestFeedAdmin_T13(t *testing.T) {
	t.Parallel()
	admin, _, conn := sourceWorld(t)
	ctx := t.Context()
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("1ab0", 16)))
	if err != nil {
		t.Fatal(err)
	}
	feeds, err := newFeedAdmin(sourcePool(t, admin, "siem_api"), key)
	if err != nil {
		t.Fatal(err)
	}
	by := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "qt-1"}, auth.NewRole(auth.RoleAdmin, nil, nil, true))
	from := auth.Origin{ClientIP: netip.MustParseAddr("192.0.2.7"), RequestID: "req-1"}
	data, err := content.Rules.ReadFile("rules/ket-noi-ip-xau.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rule, err := detect.Parse("ket-noi-ip-xau.yaml", data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		_, err := detect.Seed(ctx, tx, []detect.Rule{rule})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	text := func(sql string) (out string) {
		t.Helper()
		if err := conn.QueryRow(ctx, sql).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const trail = `SELECT coalesce(string_agg(action || ' ' || object, '; ' ORDER BY seq), '') FROM siem.audit_log`
	list := func(name string) web.Feed {
		t.Helper()
		got, err := feeds.List(ctx)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		for _, f := range got {
			if f.Name == name {
				return f
			}
		}
		t.Fatalf("không có %s trong %+v", name, got)
		return web.Feed{}
	}

	if f := list("spamhaus_drop"); f.Enabled || f.TermsChanged || f.Terms == "" || f.Attribution == "" {
		t.Errorf("trước khi bật = %+v", f)
	}
	if err := feeds.Enable(ctx, by, from, "spamhaus_drop", true); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if f := list("spamhaus_drop"); !f.Enabled || f.AcceptedBy != by.Actor || f.TermsChanged {
		t.Errorf("sau khi bật = %+v", f)
	}
	if got := text("SELECT mode FROM siem.rules WHERE rule_id = 'ket-noi-ip-xau'"); got != "alert" {
		t.Errorf("luật ở %s, muốn alert", got)
	}
	for range 2 { // lần hai không đổi gì nên không thêm dòng
		if err := feeds.Disable(ctx, by, from, "spamhaus_drop"); err != nil {
			t.Fatalf("Disable: %v", err)
		}
	}
	want := "rule.mode ket-noi-ip-xau; feed.enable spamhaus_drop; feed.disable spamhaus_drop"
	if got := text(trail); got != want {
		t.Errorf("kiểm toán = %q, muốn %q", got, want)
	}

	if err := feeds.Enable(ctx, by, from, "khong-co", true); !errors.Is(err, web.ErrNoFeed) {
		t.Errorf("danh sách không có = %v", err)
	}
	if err := feeds.SetKey(ctx, by, from, "spamhaus_drop", "abc"); !errors.Is(err, web.ErrFeedKey) {
		t.Errorf("danh sách không đòi khoá = %v", err)
	}

	// Không danh sách đi kèm nào đòi khoá: thêm một khai giả để thử đường khoá và lời báo điều khoản đã đổi.
	feeds.feeds = append(feeds.feeds, lookup.Feed{Name: "co_khoa", Title: "K", Table: "ip_xau", URL: "https://x.test/{key}", Terms: "cũ"})
	const typed = "KHOA-BI-MAT-42"
	if err := feeds.SetKey(ctx, by, from, "co_khoa", "có dấu cách"); !errors.Is(err, web.ErrFeedKey) {
		t.Errorf("khoá sai dạng = %v", err)
	}
	if err := feeds.SetKey(ctx, by, from, "co_khoa", typed); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	if f := list("co_khoa"); !f.HasKey || f.Enabled || !f.NeedsKey {
		t.Errorf("sau khi đặt khoá = %+v", f)
	}
	if got := text("SELECT encode(key_sealed, 'escape') || (SELECT string_agg(detail::text, ' ') FROM siem.audit_log) FROM siem.feeds WHERE name = 'co_khoa'"); strings.Contains(got, typed) {
		t.Errorf("khoá còn nguyên chữ trong PostgreSQL")
	}
	if err := feeds.Enable(ctx, by, from, "co_khoa", false); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	feeds.feeds[len(feeds.feeds)-1].Terms = "mới"
	if f := list("co_khoa"); !f.TermsChanged {
		t.Errorf("điều khoản đổi mà không báo: %+v", f)
	}
}

// TestFeedAdmin_Actions: tên việc mà bảng đường của web dùng cho dòng "denied" là đúng tên mà kiểm toán của danh sách
// tải dùng.
func TestFeedAdmin_Actions(t *testing.T) {
	t.Parallel()
	for route, written := range map[string]string{
		web.ActionFeedEnable: lookup.ActionFeedEnable, web.ActionFeedDisable: lookup.ActionFeedDisable, web.ActionFeedKey: lookup.ActionFeedKey,
	} {
		if route != written {
			t.Errorf("web ghi %q, kiểm toán của lookup ghi %q", route, written)
		}
	}
}
