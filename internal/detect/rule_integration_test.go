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
	"github.com/duongbui234/siem-go/internal/contract"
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
	arrived   time.Time // ingest_time; zero: bây giờ, do ClickHouse đóng dấu
	id        uuid.UUID // event_id; zero: một mã mới. Đặt để dựng bản gửi lại của cùng một dòng
	source    string    // source_id; rỗng là bastion
}

// insertLogins ghi các lần đăng nhập hỏng vào database db. ingest_time mặc định do ClickHouse đóng
// dấu, nên "tới muộn" nghĩa là at cũ mà ghi bây giờ; đặt arrived để dựng dữ liệu đã nằm trong kho từ
// trước. Ghi bằng tài khoản quản trị qua HTTP, không qua proxy.
func insertLogins(t *testing.T, db string, logins ...login) {
	t.Helper()
	rows := make([]string, len(logins))
	for i, l := range logins {
		id := l.id
		if id == uuid.Nil {
			id = uuid.New()
		}
		at := l.at.UTC().Format("2006-01-02 15:04:05.000")
		src := l.src
		if src == "" {
			src = "::"
		}
		arrived := "now64(3)"
		if !l.arrived.IsZero() {
			arrived = "'" + l.arrived.UTC().Format("2006-01-02 15:04:05.000") + "'"
		}
		source := l.source
		if source == "" {
			source = "bastion"
		}
		rows[i] = fmt.Sprintf("(unhex('%x'), '%s', '%s', '%s', %s, now() + INTERVAL 3 DAY, 3002, 2, toIPv6('%s'), '%s')",
			id[:], source, at, at, arrived, src, l.user)
	}
	testkit.ClickHouseExec(t, "INSERT INTO "+db+".events (event_id, source_id, time, received_at, ingest_time, expires_at, "+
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
	cfg.WrapLoad = everySecond
	return admin, cfg, chtest.Database(t)
}

// everySecond làm mọi luật đọc từ bảng chạy lại ở mỗi nhịp, để bài không chờ chu kỳ thật.
func everySecond(load func(context.Context) ([]detect.Rule, error)) func(context.Context) ([]detect.Rule, error) {
	return func(ctx context.Context) ([]detect.Rule, error) {
		rules, err := load(ctx)
		for i := range rules {
			rules[i].Every = time.Second
		}
		return rules, err
	}
}

// alerts trả số đếm của từng cảnh báo theo giá trị thực thể.
func alerts(t *testing.T, admin *pgxpool.Pool) map[string]int64 {
	t.Helper()
	list, err := alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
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
	// Mỗi địa chỉ có hai cửa sổ gối: cửa sổ đầu tạo, cửa sổ sau nhập (2 lần "updated"); sự kiện tới muộn làm thêm một.
	want := map[string]float64{"created,do-mat-khau": 2, "updated,do-mat-khau": 3}
	if diff := cmp.Diff(want, metricValues(t, reg, "siem_alerts_total")); diff != "" {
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
	table, err := query.Run(ctx, query.Store{Scanner: events, Aggregator: events}, bruteForce(t).Plan, span, query.AllSources(), query.DefaultLimits())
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
	eventually(t, "lần chạy hỏng được ghi", func() bool { e, _, _ := state(); return e == "store-unavailable" })
	_, mark, epoch := state()
	// Đếm lần hỏng chứ không đếm lần nhận quyền: lần thử lại vừa bắt đầu mà mở kho ngay thì nó thành công.
	eventually(t, "luật thử lại và lại hỏng", func() bool {
		_, _, n := state()
		return n > epoch && metricValues(t, reg, "siem_detect_runs_total")["error,do-mat-khau"] >= 2
	})
	if _, again, _ := state(); !again.Equal(mark) || len(alerts(t, admin)) != 0 {
		t.Fatalf("kho chết mà mốc đi từ %v tới %v, cảnh báo %v", mark, again, alerts(t, admin))
	}

	proxy.Restore()
	waitAlerts(t, admin, map[string]int64{"10.4.4.4": 2})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	runs := metricValues(t, reg, "siem_detect_runs_total")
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
		return metricValues(t, reg, "siem_detect_store_errors_total")["authentication_failed"] > 0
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
	if lastError != "store-unavailable" {
		t.Errorf("last_error = %q, muốn store-unavailable", lastError)
	}
}

var _ detect.EventStore = (*storage.Events)(nil)

// TestRule_Down80h_INV06: jobs tắt 80 giờ rồi bật lại. Cảnh báo của hiện tại có ngay, 72 giờ gần
// nhất được bù đủ theo khúc 1 giờ, còn 8 giờ đầu thành một khoảng hở ghi rõ.
func TestRule_Down80h_INV06(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))

	// Dòng trạng thái của một bản cài đã chạy rồi đứng 80 giờ.
	store := detect.NewPostgresState(connect(t, cfg.PostgresDSN), cfg.Install.ID, nil)
	if _, err := store.Register(t.Context(), detect.RuleRef{ID: "do-mat-khau", Version: 1}); err != nil {
		t.Fatal(err)
	}
	exec(t, admin, `UPDATE siem.rule_state SET covered_until = now() - interval '80 hours'`)

	now := time.Now().UTC()
	var logins []login
	for src, age := range map[string]time.Duration{"10.0.0.1": 75 * time.Hour, "10.0.0.2": 50 * time.Hour, "10.0.0.3": 0} {
		arrived := now.Add(-age - time.Second)
		at := arrived.Add(-time.Minute).Truncate(5 * time.Minute)
		logins = append(logins, login{at: at, src: src, user: "root", arrived: arrived},
			login{at: at.Add(time.Second), src: src, user: "admin", arrived: arrived})
	}
	insertLogins(t, db, logins...)

	begin := time.Now()
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.2": 2, "10.0.0.3": 2})
	t.Logf("bù 72 giờ tới cảnh báo cũ sau %s", time.Since(begin).Round(time.Millisecond))
	eventually(t, "mốc đuổi kịp", func() bool {
		marks, err := store.Marks(t.Context(), []string{"do-mat-khau"})
		return err == nil && marks["do-mat-khau"].Age < 10*time.Second
	})
	t.Logf("đuổi kịp sau %s", time.Since(begin).Round(time.Millisecond))

	// Cảnh báo của hiện tại được tạo trước cảnh báo của 50 giờ trước.
	list, err := alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 10)
	if err != nil {
		t.Fatal(err)
	}
	created := map[string]time.Time{}
	for _, a := range list {
		created[a.Entity[0].Value] = a.CreatedAt
	}
	if !created["10.0.0.3"].Before(created["10.0.0.2"]) {
		t.Errorf("cảnh báo mới tạo lúc %v, cũ lúc %v; muốn mới trước", created["10.0.0.3"], created["10.0.0.2"])
	}

	_, gaps, err := detect.Status(t.Context(), admin, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps) != 1 || gaps[0].Kind != "ingest_range" || gaps[0].Reason != "catch_up_limit" {
		t.Fatalf("khoảng hở = %+v, muốn đúng một catch_up_limit", gaps)
	}
	if width := gaps[0].To.Sub(gaps[0].From); width < 8*time.Hour-time.Minute || width > 8*time.Hour+time.Minute {
		t.Errorf("khoảng hở rộng %s, muốn khoảng 8 giờ", width)
	}
}

// TestRule_WindowIgnoresTimeZone_INV05: đổi múi giờ của bản cài rồi để luật tính lại một cửa sổ đã xong. Vẫn đúng một
// cảnh báo với cùng alert_id: cửa sổ chia theo UTC (ADR-0048), múi giờ chỉ đổi cách in. Múi +05:30 chọn vì lệch nửa
// giờ: cửa sổ mà lỡ theo giờ bản cài thì mép của nó đổi.
func TestRule_WindowIgnoresTimeZone_INV05(t *testing.T) {
	t.Parallel()
	admin, cfg, db := ruleLab(t)
	cfg.Events = reader(t, chtest.Config(db, "siem_reader"))
	at := time.Now().Add(-time.Hour).Truncate(5 * time.Minute).Add(time.Minute)
	insertLogins(t, db, login{at: at, src: "10.1.1.1"}, login{at: at.Add(time.Second), src: "10.1.1.1"})
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.1.1.1": 2})
	ids := func() []string {
		t.Helper()
		list, err := alert.NewStore(admin).List(t.Context(), contract.AllSources(), "", alert.Position{}, 100)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		out := make([]string, len(list))
		for i, a := range list {
			out[i] = a.ID
		}
		return out
	}
	before := ids()

	exec(t, admin, "UPDATE siem.install SET time_zone = 'Asia/Kolkata'")
	insertLogins(t, db, login{at: at.Add(2 * time.Second), src: "10.1.1.1"}) // buộc tính lại đúng cửa sổ đó
	waitAlerts(t, admin, map[string]int64{"10.1.1.1": 3})
	if diff := cmp.Diff(before, ids()); diff != "" {
		t.Errorf("alert_id đổi sau khi đổi múi giờ (-trước +sau):\n%s", diff)
	}
}
