//go:build integration

package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/platform/egress"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: channelAdmin (web.Channels thật) trên PostgreSQL của lab bằng role siem_api, và notify.Service thật bằng role
// siem_app gửi tin như target jobs. Trang có bài ở gói web trên kênh giả.

// TestChannelAdmin_WebToJobs_T37: kênh khai từ trang được jobs gửi được thật; địa chỉ nội bộ chưa cho phép vẫn bị chặn
// (T-37); đổi địa chỉ phải nhập lại bí mật; mỗi thay đổi một dòng kiểm toán, và không bí mật nào vào kiểm toán.
func TestChannelAdmin_WebToJobs_T37(t *testing.T) {
	t.Parallel()
	admin, _, conn := sourceWorld(t)
	ctx := t.Context()
	key, err := secretbox.ParseKey(logging.Secret(strings.Repeat("1ab0", 16)))
	if err != nil {
		t.Fatal(err)
	}
	channels := channelAdmin{db: sourcePool(t, admin, "siem_api"), key: key}
	by := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "qt-1"}, auth.NewRole(auth.RoleAdmin, nil, nil, true))
	from := auth.Origin{ClientIP: netip.MustParseAddr("192.0.2.7"), RequestID: "req-1"}

	var (
		mu       sync.Mutex
		received []string
	)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		received = append(received, r.URL.Path+" "+string(body))
	}))
	t.Cleanup(server.Close)

	const password, path, signing = "mat-khau-bimat", "/duong-bimat", "khoa-ky-cho-bai-thu" //nolint:gosec // G101: bí mật giả
	hook := web.ChannelForm{Secret: logging.Secret(server.URL + path), SigningKey: signing}
	mail := web.ChannelForm{Target: "ban@vi-du.test", Server: "10.255.255.1:587", Secret: password, MinSeverity: new(3)}
	if err := channels.Add(ctx, by, from, "moc", "webhook", hook); err != nil {
		t.Fatalf("Add webhook: %v", err)
	}
	if err := channels.Add(ctx, by, from, "thu", "email", mail); err != nil {
		t.Fatalf("Add email: %v", err)
	}
	if err := channels.Add(ctx, by, from, "moc", "webhook", hook); !errors.Is(err, web.ErrChannelExists) {
		t.Errorf("Add trùng = %v", err)
	}
	var value *web.ChannelValueError
	if err := channels.Add(ctx, by, from, "tg", "telegram", web.ChannelForm{Target: "abc!", Secret: password}); !errors.As(err, &value) || value.Kind != "telegram" || strings.Contains(err.Error(), password) {
		t.Errorf("Add telegram sai = %v", err)
	}

	startNotify(t, sourcePool(t, admin, "siem_app"), key)

	if reason, err := channels.Test(ctx, by, from, "moc", 20*time.Second); reason != "" || err != nil {
		t.Errorf("Test moc = %q %v, muốn tới nơi", reason, err)
	}
	mu.Lock()
	if len(received) != 1 || !strings.HasPrefix(received[0], path+" {") {
		t.Errorf("máy nhận được %q", received)
	}
	mu.Unlock()
	if reason, err := channels.Test(ctx, by, from, "thu", 20*time.Second); reason != "blocked" || err != nil {
		t.Errorf("Test thu = %q %v, muốn blocked", reason, err)
	}

	// Đổi máy chủ thư mà không nhập lại mật khẩu bị từ chối; nhập lại thì được.
	moved := web.ChannelForm{Server: "10.255.255.2:587"}
	if err := channels.Update(ctx, by, from, "thu", moved); !errors.Is(err, web.ErrSecretNeeded) {
		t.Errorf("Update đổi máy không có mật khẩu = %v", err)
	}
	moved.Secret = password + "-moi"
	if err := channels.Update(ctx, by, from, "thu", moved); err != nil {
		t.Errorf("Update đổi máy = %v", err)
	}
	// Địa chỉ webhook mang khoá ký: đổi một thứ phải nhập cả hai.
	if err := channels.Update(ctx, by, from, "moc", web.ChannelForm{Secret: logging.Secret(server.URL + "/khac")}); !errors.As(err, &value) {
		t.Errorf("Update địa chỉ thiếu khoá ký = %v", err)
	}
	// Form sửa của webhook luôn gửi mức và "chỉ việc gấp", ô bí mật để trống: chỉ mức đổi, địa chỉ giữ nguyên.
	if err := channels.Update(ctx, by, from, "moc", web.ChannelForm{MinSeverity: new(2), UrgentOnly: new(false)}); err != nil {
		t.Errorf("Update mức của webhook = %v", err)
	}
	// Gửi lại đúng giá trị đang có: không đổi gì, không dòng kiểm toán.
	same := web.ChannelForm{Target: "ban@vi-du.test", Server: "10.255.255.2:587", MinSeverity: new(3), UrgentOnly: new(false)}
	if err := channels.Update(ctx, by, from, "thu", same); err != nil {
		t.Errorf("Update không đổi = %v", err)
	}
	if err := channels.Update(ctx, by, from, "thu", web.ChannelForm{MinSeverity: new(5), UrgentOnly: new(true)}); err != nil {
		t.Errorf("Update mức = %v", err)
	}
	for range 2 { // lần hai không đổi gì
		if err := channels.SetEnabled(ctx, by, from, "thu", false); err != nil {
			t.Errorf("tắt thu = %v", err)
		}
	}
	if reason, err := channels.Test(ctx, by, from, "thu", time.Second); reason != web.TestOff || err != nil {
		t.Errorf("Test kênh tắt = %q %v", reason, err)
	}
	for name, err := range map[string]error{
		"Update": channels.Update(ctx, by, from, "khong", web.ChannelForm{}),
		"tắt":    channels.SetEnabled(ctx, by, from, "khong", false),
		"thử":    second(channels.Test(ctx, by, from, "khong", time.Second)),
	} {
		if !errors.Is(err, web.ErrNoChannel) {
			t.Errorf("%s kênh lạ = %v", name, err)
		}
	}

	listed, err := channels.List(ctx)
	if err != nil || len(listed) != 2 {
		t.Fatalf("List = %+v %v", listed, err)
	}
	moc, thu := listed[0], listed[1]
	if moc.Name != "moc" || moc.Target != server.URL || moc.MinSeverity != 2 || !moc.Enabled || moc.LastOK == nil {
		t.Errorf("moc = %+v", moc)
	}
	if thu.Target != "ban@vi-du.test" || thu.Server != "10.255.255.2:587" || thu.User != "ban@vi-du.test" || thu.MinSeverity != 5 ||
		!thu.UrgentOnly || thu.Enabled {
		t.Errorf("thu = %+v", thu)
	}
	messages, err := channels.Messages(ctx, 10)
	if err != nil || len(messages) != 2 {
		t.Fatalf("Messages = %+v %v", messages, err)
	}
	blocked, sent := messages[0], messages[1] // mới nhất trước
	if blocked.Channel != "thu" || blocked.SentAt != nil || blocked.Dropped == nil || blocked.LastError != "blocked" || blocked.Subject == "" {
		t.Errorf("tin bị chặn = %+v", blocked)
	}
	if sent.Channel != "moc" || sent.SentAt == nil || sent.LastError != "" {
		t.Errorf("tin đã gửi = %+v", sent)
	}

	lines, raw := auditLines(t, conn)
	var actions []string
	for _, l := range lines {
		if l.Actor != "qt-1" {
			t.Errorf("dòng kiểm toán của %q", l.Actor)
		}
		actions = append(actions, l.Action+" "+l.Object)
	}
	want := []string{
		"notify.add moc", "notify.add thu", "notify.test moc", "notify.test thu",
		"notify.update thu", "notify.update moc", "notify.update thu", "notify.update thu",
	}
	if !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}
	for _, secret := range []string{password, "bimat", signing, "10.255.255"} {
		if strings.Contains(raw, secret) {
			t.Errorf("kiểm toán có %q", secret)
		}
	}
	if !strings.Contains(raw, "192.0.2.7") || !strings.Contains(raw, "req-1") {
		t.Errorf("kiểm toán thiếu nơi gọi: %s", raw)
	}
}

// second trả lỗi của một lời gọi hai kết quả, cho bảng ở trên.
func second(_ string, err error) error { return err }

// startNotify chạy notify.Service trên db như target jobs, cho phép 127.0.0.1, và tắt nó khi bài xong.
func startNotify(t *testing.T, db notify.DB, key secretbox.Key) {
	t.Helper()
	service, err := notify.New(notify.Config{
		DB: db, Key: &key, Log: slog.New(slog.DiscardHandler),
		Out: egress.New(egress.Config{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}),
	}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- service.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt = %v", err)
		}
	})
}

// TestChannelAdmin_Actions: tên việc mà bảng đường của web dùng cho dòng "denied" là đúng tên mà kiểm toán của
// kênh dùng.
func TestChannelAdmin_Actions(t *testing.T) {
	t.Parallel()
	for route, written := range map[string]string{
		web.ActionChannelAdd: notify.ActionAdd, web.ActionChannelUpdate: notify.ActionUpdate, web.ActionChannelTest: notify.ActionTest,
	} {
		if route != written {
			t.Errorf("web ghi %q, kiểm toán của notify ghi %q", route, written)
		}
	}
}
