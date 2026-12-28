//go:build integration

package detect_test

import (
	"encoding/json"
	"fmt"
	"strconv"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Seam: Backtester và target jobs trên cùng một ClickHouse và PostgreSQL thật. Đây là bài khoá "chạy thử và chạy thật
// là một": cả hai được so trên cùng log, cùng luật, cùng ngoại lệ.

// ruleDays đọc những gì một luật đã làm ra thật, gom theo ngày của loc, thành đúng các dòng mà lần thử phải trả.
func ruleDays(t *testing.T, admin *pgxpool.Pool, signals []detect.Signal, rule string, from, to time.Time, loc *time.Location) [][]string {
	t.Helper()
	// day là số đo của một ngày.
	type day struct {
		signals, suppressed, alerts int
		entities                    map[[32]byte]bool
	}
	days := map[string]*day{}
	var order []string
	for d := from; d.Before(to); d = d.AddDate(0, 0, 1) {
		key := d.In(loc).Format(time.DateOnly)
		days[key], order = &day{entities: map[[32]byte]bool{}}, append(order, key)
	}
	// Một tín hiệu được gửi lại khi cửa sổ được tính lại, cùng mã: đếm theo mã.
	seen := map[ids.SignalID]bool{}
	for _, s := range signals {
		if s.RuleID != rule || seen[s.ID] {
			continue
		}
		seen[s.ID] = true
		d := days[s.WindowStart.In(loc).Format(time.DateOnly)]
		d.signals++
		d.entities[ids.EntityHash(s.Entity)] = true
		if s.Exception != uuid.Nil {
			d.suppressed++
		}
	}
	rows, err := admin.Query(t.Context(), "SELECT window_start FROM siem.alerts WHERE rule_id = $1", rule)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		if err := rows.Scan(&at); err != nil {
			t.Fatal(err)
		}
		days[at.In(loc).Format(time.DateOnly)].alerts++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	out := make([][]string, len(order))
	for i, key := range order {
		d := days[key]
		out[i] = []string{key, strconv.Itoa(d.signals), strconv.Itoa(len(d.entities)), strconv.Itoa(d.suppressed), strconv.Itoa(d.alerts)}
	}
	return out
}

// TestBacktest_SameAsLive: ba ngày log với đợt lặp trong thời gian nguội, đợt sau khi hết nguội, đợt vắt ranh giới cửa sổ
// và một máy được ngoại lệ. jobs chạy thật trên đó; rồi lần thử của cùng tệp luật phải ra đúng số tín hiệu, thực thể,
// tín hiệu bị chặn và cảnh báo của từng ngày, cho cả luật có stats lẫn luật khớp từng sự kiện, mà không ghi thêm gì.
func TestBacktest_SameAsLive(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"do-mat-khau": ruleYAML("do-mat-khau", 1, "cooldown: 1h\n"),
		"moi-lan":     perEvent("src_endpoint.ip"),
	}
	admin, cfg := database(t)
	seed(t, admin, files["do-mat-khau"], files["moi-lan"])
	cfg.WrapLoad = everySecond
	db := chtest.Database(t)
	events := reader(t, chtest.Config(db, "siem_reader"))
	cfg.Events = events
	kept := &lake{t: t}
	cfg.Signals = kept
	if _, err := except(t, admin, detect.NewException{Condition: "src_endpoint.ip=10.0.0.9"}); err != nil {
		t.Fatalf("CreateException: %v", err)
	}

	var logins []login
	for _, age := range []time.Duration{2 * time.Hour, 27 * time.Hour, 51 * time.Hour} {
		anchor := time.Now().Add(-age).Truncate(5 * time.Minute)
		// burst là n lần đăng nhập hỏng của src rải trên một phút, từ after phút sau anchor.
		burst := func(src string, after, n int) {
			from := anchor.Add(time.Duration(after) * time.Minute)
			logins = append(logins, spread(src, from, from.Add(time.Minute), n)...)
		}
		burst("10.0.0.1", 1, 4)
		burst("10.0.0.1", 31, 3) // còn nguội
		burst("10.0.0.1", 90, 3) // hết nguội
		burst("10.0.0.2", 4, 4)  // vắt ranh giới 5 phút
		burst("10.0.0.9", 10, 3) // được ngoại lệ
		logins = append(logins, login{at: anchor.Add(20 * time.Minute), src: "10.0.0.3"})
	}
	insertLogins(t, db, logins...)
	inserted := time.Now()

	r := start(t, cfg, prometheus.NewRegistry())
	eventually(t, "cả hai luật đã xét hết log vừa ghi", func() bool {
		var done int
		err := admin.QueryRow(t.Context(), "SELECT count(*) FROM siem.rule_state WHERE covered_until > $1",
			inserted.Add(2*time.Second)).Scan(&done)
		return err == nil && done == len(files)
	})
	r.cancel()
	if err := <-r.done; err != nil {
		t.Fatalf("Run: %v", err)
	}

	// written đếm mọi thứ một lần chạy thật ghi vào PostgreSQL mà lần thử không được đụng.
	written := func() (out string) {
		t.Helper()
		err := admin.QueryRow(t.Context(), `SELECT concat_ws(' ', (SELECT count(*) FROM siem.alerts), (SELECT sum(event_count) FROM siem.alerts),
(SELECT count(*) FROM siem.rule_signals), (SELECT count(*) FROM siem.rule_gaps), (SELECT count(*) FROM siem.outbox),
(SELECT sum(hits) FROM siem.exceptions))`).Scan(&out)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	before, sent := written(), len(kept.signals())

	loc := time.FixedZone("ICT", 7*3600)
	now := time.Now()
	y, m, d := now.In(loc).Date()
	past := query.TimeRange{From: time.Date(y, m, d-3, 0, 0, 0, 0, loc), To: now}
	tester := detect.NewBacktester(events, connect(t, cfg.PostgresDSN))
	for rule, file := range files {
		t.Run(rule, func(t *testing.T) {
			want := ruleDays(t, admin, kept.signals(), rule, past.From, past.To, loc)
			// Bài chỉ có nghĩa khi chạy thật có đủ mặt: nhiều ngày có cảnh báo, có tín hiệu bị chặn, và có tín hiệu đã gộp.
			signals, suppressed, alerts := totals(want)
			if alerts < 6 || suppressed == 0 || signals-suppressed <= alerts {
				t.Fatalf("chạy thật ra %d tín hiệu, %d bị chặn, %d cảnh báo: dữ liệu của bài không còn thử được gì", signals, suppressed, alerts)
			}
			job, err := json.Marshal(detect.BacktestJob{RuleID: rule, Source: file})
			if err != nil {
				t.Fatal(err)
			}
			got, err := tester.Run(t.Context(), job, past, query.AllSources(), loc)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if got.Partial {
				t.Errorf("lần thử thiếu: %v", got.Flags)
			}
			if diff := gocmp.Diff(want, got.Rows); diff != "" {
				t.Errorf("theo ngày (-chạy thật +thử):\n%s", diff)
			}
		})
	}
	if after := written(); after != before || len(kept.signals()) != sent {
		t.Errorf("lần thử đã ghi: %q thành %q, tín hiệu %d thành %d", before, after, sent, len(kept.signals()))
	}
}

// totals cộng cột tín hiệu, tín hiệu bị chặn và cảnh báo của các dòng.
func totals(rows [][]string) (signals, suppressed, alerts int) {
	// number đọc một ô số; ô của bài luôn là số.
	number := func(cell string) int {
		n, err := strconv.Atoi(cell)
		if err != nil {
			panic(fmt.Sprintf("ô %q không phải số", cell))
		}
		return n
	}
	for _, row := range rows {
		signals, suppressed, alerts = signals+number(row[1]), suppressed+number(row[3]), alerts+number(row[4])
	}
	return signals, suppressed, alerts
}
