//go:build integration

package detect_test

import (
	"fmt"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: target jobs trên ClickHouse và PostgreSQL thật: luật khớp từng sự kiện (ticket 36) đi trọn đường từ sự kiện tới
// tín hiệu, dòng cảnh báo, khoảng hở và sự cố vận hành.

// manyLogins ghi n lần đăng nhập hỏng bằng một câu INSERT ... SELECT, mỗi lần cách nhau 1 ms tính từ from. src là biểu
// thức ClickHouse cho địa chỉ nguồn, viết theo biến number. Gửi trăm nghìn dòng VALUES qua HTTP thì chậm và phình.
func manyLogins(t *testing.T, db string, from time.Time, n int, src string) {
	t.Helper()
	testkit.ClickHouseExec(t, fmt.Sprintf("INSERT INTO %s.events (event_id, source_id, time, received_at, ingest_time, "+
		"expires_at, class_uid, status_id, src_ip) SELECT MD5(concat('%s', toString(number))), 'bastion', "+
		"toDateTime64('%s', 3, 'UTC') + toIntervalMillisecond(number) AS at, at, now64(3), now() + INTERVAL 3 DAY, 3002, 2, "+
		"toIPv6(%s) FROM numbers(%d)", db, uuid.NewString(), from.UTC().Format("2006-01-02 15:04:05.000"), src, n))
}

// bySource đếm tín hiệu theo giá trị của trường thực thể đầu tiên.
func bySource(signals []detect.Signal) map[string]int {
	out := map[string]int{}
	for _, s := range signals {
		out[s.Entity[0].Value]++
	}
	return out
}

// gapReasons trả các lý do khoảng hở đã ghi cho luật moi-lan, xếp theo tên.
func gapReasons(t *testing.T, admin *pgxpool.Pool) []string {
	t.Helper()
	var reasons []string
	if err := admin.QueryRow(t.Context(), `SELECT coalesce(array_agg(DISTINCT reason ORDER BY reason), '{}')
FROM siem.rule_gaps WHERE rule_id = 'moi-lan'`).Scan(&reasons); err != nil {
		t.Fatalf("đọc khoảng hở: %v", err)
	}
	return reasons
}

// uncovered chạy việc canh một lượt và nói có sự cố "luật không phủ hết" cho moi-lan không.
func uncovered(t *testing.T, cfg detect.Config) bool {
	t.Helper()
	out, err := detect.CheckJob(connect(t, cfg.PostgresDSN), slog.New(slog.DiscardHandler), nil).Run(t.Context(), nil)
	if err != nil {
		t.Fatalf("CheckJob: %v", err)
	}
	for _, p := range out.Problems {
		if p.Key == "rule-uncovered:moi-lan" {
			return p.Urgent
		}
	}
	return false
}

// TestRule_NoisyHostKeepsQuietOne_INV10: một máy ồn 100.000 sự kiện và một máy im đúng một sự kiện, cũ hơn mọi sự kiện
// ồn, nên "giữ 2.000 cái mới nhất" sẽ bỏ nó. Máy im vẫn có tín hiệu và cảnh báo; cảnh báo của máy ồn đếm đủ; lần chạy
// là "một phần" nhưng không có sự cố "không phủ hết". Sau đó máy thứ ba tới: lần tính lại giữ đúng tập cũ, chỉ ghi thêm
// đúng một tín hiệu (INV-05).
func TestRule_NoisyHostKeepsQuietOne_INV10(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, perEvent("src_endpoint.ip"))
	sink := cfg.Signals.(*lake)
	b := boundary()
	insertLogins(t, db, login{at: b.Add(10 * time.Second), src: "10.0.0.2"})
	manyLogins(t, db, b.Add(time.Minute), 100_000, "'10.0.0.1'")
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.1": 100_000, "10.0.0.2": 1})
	if got := bySource(sink.signals()); got["10.0.0.2"] != 1 || got["10.0.0.1"] != 1999 {
		t.Errorf("tín hiệu theo máy = %v, muốn 1999 của máy ồn và 1 của máy im", got)
	}
	if got := gapReasons(t, admin); !slices.Equal(got, []string{"too_many_results"}) {
		t.Errorf("lý do khoảng hở = %v, muốn chỉ too_many_results", got)
	}
	if uncovered(t, cfg) {
		t.Error("có sự cố \"không phủ hết\" dù mọi máy đều có cảnh báo")
	}

	insertLogins(t, db, login{at: b.Add(20 * time.Second), src: "10.0.0.3"})
	waitAlerts(t, admin, map[string]int64{"10.0.0.1": 100_000, "10.0.0.2": 1, "10.0.0.3": 1})
	if got := sink.signals(); len(got) != 2001 {
		t.Errorf("tổng tín hiệu sau khi tính lại = %d, muốn 2001: %v", len(got), bySource(got))
	}
}

// TestRule_PerEvent_EmptyEntity: thực thể rỗng được thay bằng event_id, nên hai sự kiện cùng thiếu địa chỉ ra hai cảnh
// báo, còn hai sự kiện của một máy nhập làm một (ADR-0036 mục 2).
func TestRule_PerEvent_EmptyEntity(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, perEvent("src_endpoint.ip"))
	b := boundary()
	first, second := uuid.New(), uuid.New()
	insertLogins(t, db,
		login{at: b.Add(10 * time.Second), src: "10.0.0.5"},
		login{at: b.Add(20 * time.Second), src: "10.0.0.5"},
		login{at: b.Add(30 * time.Second), id: first},
		login{at: b.Add(40 * time.Second), id: second},
	)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{
		"10.0.0.5": 2, fmt.Sprintf("%x", first[:]): 1, fmt.Sprintf("%x", second[:]): 1,
	})
}

// TestRule_PerEvent_EventIDEntity: entity là event_id thì mỗi sự kiện một cảnh báo và một tín hiệu mang giờ của sự kiện,
// dù cùng một máy.
func TestRule_PerEvent_EventIDEntity(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, perEvent("event_id"))
	sink := cfg.Signals.(*lake)
	b := boundary()
	logins := spread("10.0.0.5", b.Add(time.Minute), b.Add(2*time.Minute), 3)
	insertLogins(t, db, logins...)
	start(t, cfg, prometheus.NewRegistry())
	want := map[string]int64{}
	for _, l := range logins {
		want[fmt.Sprintf("%x", l.id[:])] = 1
	}
	waitAlerts(t, admin, want)
	got := sink.signals()
	if len(got) != 3 {
		t.Fatalf("%d tín hiệu, muốn 3", len(got))
	}
	for _, s := range got {
		i := slices.IndexFunc(logins, func(l login) bool { return fmt.Sprintf("%x", l.id[:]) == s.Entity[0].Value })
		if i < 0 || !s.At.Equal(logins[i].at.Truncate(time.Millisecond)) || s.Count != 1 {
			t.Errorf("tín hiệu %s lúc %s đếm %d không khớp sự kiện nào", s.Entity[0].Value, s.At, s.Count)
		}
	}
}

// TestRule_TooManyEntities_INV10: 2.500 máy trong một cửa sổ thì 500 máy không thể có cảnh báo. Lần chạy là "một phần",
// khoảng hở nói rõ lý do, và việc canh mở sự cố gấp "luật không phủ hết".
func TestRule_TooManyEntities_INV10(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, perEvent("src_endpoint.ip"))
	sink := cfg.Signals.(*lake)
	manyLogins(t, db, boundary().Add(time.Minute), 2500, "concat('10.1.', toString(intDiv(number, 250)), '.', toString(number % 250 + 1))")
	r := start(t, cfg, prometheus.NewRegistry())
	eventually(t, "2000 cảnh báo và khoảng hở too_many_entities", func() bool {
		var n int
		if err := admin.QueryRow(t.Context(), `SELECT count(*) FROM siem.alerts`).Scan(&n); err != nil {
			t.Fatalf("đếm cảnh báo: %v", err)
		}
		return n == 2000 && slices.Contains(gapReasons(t, admin), "too_many_entities")
	})
	if got := len(sink.signals()); got != 2000 {
		t.Errorf("%d tín hiệu, muốn 2000", got)
	}
	if !uncovered(t, cfg) {
		t.Error("thiếu sự cố gấp rule-uncovered:moi-lan")
	}

	// jobs dừng rồi thì khoảng hở chỉ còn những dòng bài tự đặt. Cửa sổ quá trần số dòng cũng là không phủ hết; lý do
	// khác có chữ "limit" thì không.
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	for reason, want := range map[string]bool{"too_many_events": true, "catch_up_limit": false, "limit": false} {
		exec(t, admin, "DELETE FROM siem.rule_gaps")
		exec(t, admin, "INSERT INTO siem.rule_gaps (rule_id, kind, from_time, to_time, reason) "+
			"VALUES ('moi-lan', 'event_window', now() - interval '5 minutes', now(), '"+reason+"')")
		if got := uncovered(t, cfg); got != want {
			t.Errorf("khoảng hở %s: có sự cố không phủ hết = %v, muốn %v", reason, got, want)
		}
	}
}

// TestRule_PerEvent_ExceptionAndMerge: ngoại lệ xét trên từng sự kiện. Máy còn một sự kiện ngoài ngoại lệ vẫn có cảnh
// báo, đếm mọi sự kiện của nó qua hai cửa sổ được thời gian nguội nhập lại (INV-11); máy mà sự kiện nào cũng bị chặn thì
// không. Tín hiệu bị chặn vẫn được ghi, mang mã ngoại lệ.
func TestRule_PerEvent_ExceptionAndMerge(t *testing.T) {
	t.Parallel()
	admin, cfg, db := windowLab(t, perEvent("src_endpoint.ip"))
	sink := cfg.Signals.(*lake)
	id, err := except(t, admin, detect.NewException{
		RuleID: "moi-lan", Condition: "user.name=svc", Reason: "tài khoản dịch vụ", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateException: %v", err)
	}
	b := boundary()
	login1 := func(offset time.Duration, src, user string) login {
		return login{at: b.Add(offset), src: src, user: user}
	}
	insertLogins(t, db,
		login1(-3*time.Minute, "10.0.0.1", "svc"), login1(-2*time.Minute, "10.0.0.1", "root"),
		login1(time.Minute, "10.0.0.1", "svc"), login1(2*time.Minute, "10.0.0.1", "root"), login1(3*time.Minute, "10.0.0.1", "svc"),
		login1(time.Minute, "10.0.0.2", "svc"), login1(2*time.Minute, "10.0.0.2", "svc"),
	)
	start(t, cfg, prometheus.NewRegistry())
	waitAlerts(t, admin, map[string]int64{"10.0.0.1": 5})
	blocked := map[string]int{}
	for _, s := range sink.signals() {
		if s.Exception == id {
			blocked[s.Entity[0].Value]++
		}
	}
	if got := len(sink.signals()); got != 7 || blocked["10.0.0.1"] != 3 || blocked["10.0.0.2"] != 2 {
		t.Errorf("%d tín hiệu, bị chặn %v; muốn 7, chặn 3 của .1 và 2 của .2", got, blocked)
	}
}
