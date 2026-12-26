//go:build integration

package notify

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// bellURL có dạng địa chỉ mà Healthchecks.io cấp, giá trị bịa.
const bellURL = logging.Secret("https://hc-ping.com/00000000-ma-bia-cho-bai-thu")

// bell dựng nhịp chuông trên PostgreSQL của p, gửi tới bên nhận giả.
func (p *post) bell(t *testing.T, to *webServer) *Heartbeat {
	t.Helper()
	h, err := NewHeartbeat(HeartbeatConfig{URL: bellURL, Watch: "issues", DB: p.app, Out: both{loopback(), to}, Log: slog.New(slog.NewTextHandler(&p.log, nil))}, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestHeartbeat_StopsWhenBlind: nhịp chỉ đi khi siem-go còn báo được cho người. Việc canh sự cố dừng, hay mọi kênh cùng kẹt quá 15 phút, thì im, dù tiến trình vẫn sống; còn một kênh thông thì vẫn đi. Chưa khai kênh nào thì không phải là kẹt.
func TestHeartbeat_StopsWhenBlind(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	to := newWebServer(t)
	h := p.bell(t, to)
	check := func(what string, want error) {
		t.Helper()
		_, before := to.last()
		err := h.beat(t.Context())
		_, after := to.last()
		if (err == nil) != (want == nil) || want != nil && err.Error() != want.Error() {
			t.Errorf("%s: beat = %v, muốn %v", what, err, want)
		}
		if sent := after > before; sent != (want == nil) {
			t.Errorf("%s: có nhịp ra ngoài: %v", what, sent)
		}
	}

	check("việc canh chưa chạy lần nào", errWatchStopped)
	if err := lease.Record(t.Context(), p.app, "issues", 30*time.Second, lease.Outcome{}, nil); err != nil {
		t.Fatal(err)
	}
	check("mọi thứ tốt", nil)
	p.exec(t, "UPDATE siem.job_state SET last_ok_at = now() - interval '3 minutes'")
	check("việc canh dừng ba phút", errWatchStopped)
	p.exec(t, "UPDATE siem.job_state SET last_ok_at = now() + interval '7 hours'")
	check("đồng hồ vừa bị chỉnh lùi: lượt tốt ở tương lai không nói lên điều gì", errWatchStopped)
	p.exec(t, "UPDATE siem.job_state SET last_ok_at = now()")

	p.put(t, "a:open")
	p.exec(t, "UPDATE siem.outbox SET created_at = now() - interval '10 minutes'")
	p.exec(t, "UPDATE siem.notify_channels SET failures = 5")
	check("kênh hỏng, nợ tin mười phút", nil)
	p.exec(t, "UPDATE siem.outbox SET created_at = now() - interval '16 minutes'")
	check("kênh duy nhất kẹt 16 phút", errAllStuck)

	if err := Add(t.Context(), p.admin, p.key, Channel{Name: "phone", Kind: Telegram, Target: "42", MinSeverity: 4, Enabled: true}, botToken); err != nil {
		t.Fatal(err)
	}
	check("còn một kênh thông", nil)
	p.exec(t, "UPDATE siem.notify_channels SET enabled = false WHERE name = 'phone'")
	check("kênh thông đã bị tắt", errAllStuck)
	p.exec(t, "UPDATE siem.notify_channels SET failures = 0")
	check("máy vừa bật, tin của tối qua đang chờ mà kênh chưa hỏng", nil)
	p.exec(t, "UPDATE siem.notify_channels SET enabled = false")
	check("không kênh nào bật", nil)

	p.app.Close()
	if err := h.beat(t.Context()); err == nil {
		t.Error("PostgreSQL chết mà vẫn có nhịp")
	}
}

// TestHeartbeat_BodyIsEmpty_T11: bên ngoài không biết gì ngoài một địa chỉ IP còn sống: thân rỗng, không tiêu đề nào mang tên hay phiên bản của siem-go, và địa chỉ không vào log khi bên đó từ chối.
func TestHeartbeat_BodyIsEmpty_T11(t *testing.T) {
	t.Parallel()
	p := newPost(t)
	to := newWebServer(t)
	h := p.bell(t, to)
	if err := lease.Record(t.Context(), p.app, "issues", 30*time.Second, lease.Outcome{}, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.beat(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, _ := to.last()
	if got.body != "" || got.address != bellURL.Reveal() {
		t.Errorf("nhịp mang %q tới %s", got.body, got.address)
	}
	for name, values := range got.header {
		// X-Address là của bên nhận giả; ba cái còn lại là của net/http.
		if !slices.Contains([]string{"X-Address", "Accept-Encoding", "Content-Length", "User-Agent"}, name) || strings.Contains(strings.ToLower(strings.Join(values, "")), "siem") && name != "X-Address" {
			t.Errorf("tiêu đề lạ: %s: %v", name, values)
		}
	}

	to.answer(404, "", nil)
	h.every = 20 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if log := p.log.String(); strings.Count(log, "no heartbeat was sent") != 1 || !strings.Contains(log, "http-404") || strings.Contains(log, "ma-bia") {
		t.Errorf("log, muốn đúng một dòng và không có địa chỉ:\n%s", log)
	}
	for _, bad := range []logging.Secret{"", "http://hc-ping.com/ma-bia", "hc-ping.com/ma-bia", "https://ban:ma-bia@hc-ping.com/"} {
		if err := CheckHeartbeatURL(bad); err == nil || strings.Contains(err.Error(), "ma-bia") {
			t.Errorf("CheckHeartbeatURL = %v, muốn lỗi không mang địa chỉ", err)
		}
	}
}
