//go:build integration

package detect_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: target jobs chạy trên PostgreSQL và ClickHouse thật của lab. Bài ghi sự kiện vào kho rồi
// đọc cảnh báo bằng kho cảnh báo, không gọi vào bên trong detect.

// login là một lần đăng nhập SSH hỏng ghi thẳng vào bảng events. src rỗng là thiếu địa chỉ.
type login struct {
	at        time.Time
	src, user string
}

// insertLogins ghi các lần đăng nhập hỏng vào database db. ingest_time do ClickHouse đóng dấu, nên
// "tới muộn" nghĩa là at cũ mà ghi bây giờ. Ghi bằng tài khoản quản trị qua HTTP, không qua proxy.
func insertLogins(t *testing.T, db string, logins ...login) {
	t.Helper()
	rows := make([]string, len(logins))
	for i, l := range logins {
		id := uuid.New()
		at := l.at.UTC().Format("2006-01-02 15:04:05.000")
		src := l.src
		if src == "" {
			src = "::"
		}
		rows[i] = fmt.Sprintf("(unhex('%x'), 'bastion', '%s', '%s', now() + INTERVAL 3 DAY, 3002, 2, toIPv6('%s'), '%s')",
			id[:], at, at, src, l.user)
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, source_id, time, received_at, expires_at, "+
		"class_uid, status_id, src_ip, user_name) VALUES "+strings.Join(rows, ", "))
}

// reader mở bộ đọc sự kiện theo cfg, đóng khi bài xong.
func reader(t *testing.T, cfg chquery.Config) *storage.Events {
	t.Helper()
	client, err := chquery.Open(t.Context(), cfg)
	if err != nil {
		t.Fatalf("chquery.Open: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return storage.NewEvents(client)
}

// ruleLab dựng một database PostgreSQL và một database ClickHouse cho luật dò mật khẩu rút gọn chạy
// lại ở mỗi nhịp.
func ruleLab(t *testing.T) (admin *pgxpool.Pool, cfg detect.Config, db string) {
	t.Helper()
	admin, cfg = database(t, "do-mat-khau")
	cfg.Rules[0].Every = time.Second
	return admin, cfg, chtest.Database(t)
}

// alerts trả số đếm của từng cảnh báo theo giá trị thực thể.
func alerts(t *testing.T, admin *pgxpool.Pool) map[string]int64 {
	t.Helper()
	list, err := alert.NewStore(admin).List(t.Context(), "", alert.Position{}, 100)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	out := map[string]int64{}
	for _, a := range list {
		out[a.Entity[0].Value] += a.EventCount
	}
	if len(out) != len(list) {
		t.Fatalf("hai cảnh báo cùng thực thể: %+v", list)
	}
	return out
}

// waitAlerts chờ tới khi các cảnh báo đúng bằng want.
func waitAlerts(t *testing.T, admin *pgxpool.Pool, want map[string]int64) {
	t.Helper()
	eventually(t, fmt.Sprintf("cảnh báo %v", want), func() bool { return cmp.Equal(alerts(t, admin), want) })
}

// counters trả mọi giá trị của một counter có nhãn, khoá là các giá trị nhãn theo thứ tự tên nhãn.
func counters(t *testing.T, reg *prometheus.Registry, name string) map[string]float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			var labels []string
			for _, l := range m.GetLabel() {
				labels = append(labels, l.GetValue())
			}
			out[strings.Join(labels, ",")] = m.GetCounter().GetValue()
		}
	}
	return out
}

// TestRule_LateEvents_INV07: sự kiện tới muộn 1 giờ và 25 giờ vẫn thành cảnh báo. Thêm một sự kiện
// vào cửa sổ cũ thì lần chạy sau tính lại trọn cửa sổ và cập nhật đúng cảnh báo đó, không đẻ cái
// thứ hai (INV-05).
func TestRule_LateEvents_INV07(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	// Đặt ở phút đầu của một cửa sổ 5 phút để các sự kiện cùng cụm không bị chia đôi.
	ago := func(age time.Duration) time.Time {
		return time.Now().Add(-age).Truncate(5 * time.Minute).Add(time.Minute)
	}
	hour, day := ago(time.Hour), ago(25*time.Hour)
	insertLogins(t, db,
		login{at: hour, src: "10.1.1.1"}, login{at: hour.Add(time.Second), src: "10.1.1.1"},
		login{at: day, src: "10.2.2.2"}, login{at: day.Add(time.Second), src: "10.2.2.2"})
	reg := prometheus.NewRegistry()
	r := start(t, cfg, reg)
	waitAlerts(t, admin, map[string]int64{"10.1.1.1": 2, "10.2.2.2": 2})

	insertLogins(t, db, login{at: hour.Add(2 * time.Second), src: "10.1.1.1"})
	waitAlerts(t, admin, map[string]int64{"10.1.1.1": 3, "10.2.2.2": 2})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := map[string]float64{"created,do-mat-khau": 2, "updated,do-mat-khau": 1}
	if diff := cmp.Diff(want, counters(t, reg, "siem_alerts_total")); diff != "" {
		t.Errorf("siem_alerts_total (-muốn +nhận):\n%s", diff)
	}
}

// TestRule_EmptyEntityStillAlerts: sự kiện thiếu trường thực thể vẫn ra cảnh báo, với thực thể rỗng
// (ADR-0036 mục 2).
func TestRule_EmptyEntityStillAlerts(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	now := time.Now().Truncate(time.Second)
	insertLogins(t, db, login{at: now}, login{at: now})
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"": 2})
}

// TestQuery_OneConnection_Nano24: PostgreSQL và ClickHouse mỗi bên chỉ một kết nối thì một lần chạy
// luật vẫn ghi được cảnh báo và một câu truy vấn chen vào vẫn xong. Chỗ nào giữ kết nối này để chờ
// kết nối nữa thì bài treo tới hết hạn.
func TestQuery_OneConnection_Nano24(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	u, err := url.Parse(cfg.PostgresDSN.Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	q := u.Query()
	q.Set("pool_max_conns", "1")
	u.RawQuery = q.Encode()
	cfg.PostgresDSN = logging.Secret(u.String())
	ch := chtest.Config(db, "siem_reader")
	ch.MaxConns = 1
	events := reader(t, ch)
	cfg.Events = events
	now := time.Now().Truncate(time.Second)
	insertLogins(t, db, login{at: now, src: "10.3.3.3"}, login{at: now, src: "10.3.3.3"})
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.3.3.3": 2})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	span := query.TimeRange{From: now.Add(-time.Hour), To: now.Add(time.Hour)}
	table, err := query.Run(ctx, query.Store{Scanner: events, Aggregator: events}, cfg.Rules[0].Plan, span, query.DefaultLimits())
	if err != nil || len(table.Rows) != 1 {
		t.Errorf("query.Run = %+v, %v; muốn một dòng", table.Rows, err)
	}
}

// Kho sự kiện chết thì mốc đứng yên và luật thử lại; sống lại thì tính bù những gì tới trong lúc đó.
// Log của cả đợt không mang giá trị thực thể nào (T-17).
func TestRule_ClickHouseDown(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	ch := chtest.Config(db, "siem_reader")
	proxy := testkit.NewProxy(t, ch.Addr[0])
	ch.Addr = []string{proxy.Addr()}
	cfg.Events = reader(t, ch)
	proxy.Cut()
	now := time.Now().Truncate(time.Second)
	insertLogins(t, db,
		login{at: now, src: "10.4.4.4", user: "canary-user-7731"}, login{at: now, src: "10.4.4.4", user: "canary-user-7731"})
	var logs bytes.Buffer
	reg := prometheus.NewRegistry()
	r := startLogged(t, cfg, reg, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	// state đọc loại lỗi đang ghi, mốc và thế hệ của luật.
	state := func() (lastError string, mark time.Time, epoch int64) {
		t.Helper()
		err := admin.QueryRow(t.Context(),
			`SELECT coalesce(last_error, ''), covered_until, lease_epoch FROM siem.rule_state`).Scan(&lastError, &mark, &epoch)
		if err != nil {
			return "", time.Time{}, 0 // chưa đăng ký
		}
		return lastError, mark, epoch
	}
	eventually(t, "lần chạy hỏng được ghi", func() bool { e, _, _ := state(); return e == "unavailable" })
	_, mark, epoch := state()
	eventually(t, "luật thử lại", func() bool { _, _, n := state(); return n > epoch })
	if _, again, _ := state(); !again.Equal(mark) || len(alerts(t, admin)) != 0 {
		t.Fatalf("kho chết mà mốc đi từ %v tới %v, cảnh báo %v", mark, again, alerts(t, admin))
	}

	proxy.Restore()
	waitAlerts(t, admin, map[string]int64{"10.4.4.4": 2})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	runs := counters(t, reg, "siem_detect_runs_total")
	if runs["error,do-mat-khau"] < 2 || runs["ok,do-mat-khau"] < 1 {
		t.Errorf("siem_detect_runs_total = %v, muốn các lần hỏng và ít nhất một lần tốt", runs)
	}
	text := logs.String()
	if !strings.Contains(text, `"alert_id"`) {
		t.Error("cảnh báo mới không được log kèm alert_id")
	}
	for _, value := range []string{"10.4.4.4", "canary-user-7731"} {
		if strings.Contains(text, value) {
			t.Errorf("log mang giá trị lấy từ sự kiện: %q", value)
		}
	}
}

// Sai mật khẩu ClickHouse là chuyện của vận hành: jobs không thoát, mốc đứng yên, và metric theo loại
// lỗi kêu cho người trực (LLD 04 mục 6).
func TestRule_WrongPassword(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	ch := chtest.Config(db, "siem_reader")
	ch.Password = "wrong-on-purpose"
	client, err := chquery.OpenLazy(ch)
	if err != nil {
		t.Fatalf("OpenLazy: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	cfg.Events = storage.NewEvents(client)
	reg := prometheus.NewRegistry()
	r := start(t, cfg, reg)

	eventually(t, "metric sai mật khẩu", func() bool {
		return counters(t, reg, "siem_detect_store_errors_total")["authentication_failed"] > 0
	})
	select {
	case err := <-r.done:
		t.Fatalf("jobs thoát vì sai mật khẩu: %v", err)
	default:
	}
	var lastError string
	eventually(t, "loại lỗi được ghi", func() bool {
		err := admin.QueryRow(t.Context(), `SELECT coalesce(last_error, '') FROM siem.rule_state`).Scan(&lastError)
		return err == nil && lastError != ""
	})
	if lastError != "unavailable" {
		t.Errorf("last_error = %q, muốn unavailable", lastError)
	}
}

var _ detect.EventStore = (*storage.Events)(nil)
