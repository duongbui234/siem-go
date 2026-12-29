//go:build benchdashboard

// Package benchdashboard_test đo G3B-12: mở một trang mà mỗi ô chạy câu tìm thật trên kho mất bao lâu. Chạy bằng
// `make bench-dashboard` trên lab. Bài tạo database ClickHouse riêng, sinh dữ liệu trong 24 giờ qua theo đúng bốn dạng
// log của loggen (sshd, nginx, tường lửa, sysmon; cùng tỉ lệ với scripts/bench-search-data.sh), đo, rồi xoá database.
//
// Trần của tài khoản tìm là của lab (ClickHouse tự chọn số luồng, nhiều bộ nhớ hơn kiểu một máy); bài không đổi trần
// dùng chung của lab. Làn là 1, như kiểu một máy: các ô chạy lần lượt.
package benchdashboard_test

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// page là một trang tám ô giống các trang đăng nhập và tổng quan sẽ có: số, đường theo giờ, nhóm theo một trường, bảng.
const page = `id: do
name: Đo
vars:
  - {name: may, field: device.hostname}
panels:
  - {title: Tổng sự kiện, viz: number, query: 'device.hostname=$may | stats count()', size: {w: 3, h: 2}}
  - {title: Đăng nhập hỏng, viz: number, query: 'class_uid=3002 status_id=2 device.hostname=$may | stats count()', size: {w: 3, h: 2}}
  - {title: Địa chỉ hỏng khác nhau, viz: number, query: 'class_uid=3002 status_id=2 device.hostname=$may | stats dc(src_endpoint.ip)', size: {w: 3, h: 2}}
  - {title: Người dùng khác nhau, viz: number, query: 'device.hostname=$may | stats dc(user.name)', size: {w: 3, h: 2}}
  - {title: Hỏng theo giờ, viz: line, query: 'class_uid=3002 status_id=2 device.hostname=$may | timechart span=1h count()', size: {w: 12, h: 3}}
  - {title: Theo nguồn, viz: bar, query: 'device.hostname=$may | stats count() by source_id', size: {w: 6, h: 3}}
  - {title: Địa chỉ hỏng nhiều, viz: table, query: 'class_uid=3002 status_id=2 device.hostname=$may | top 10 src_endpoint.ip', size: {w: 6, h: 3}}
  - {title: Người dùng bị thử nhiều, viz: table, query: 'class_uid=3002 status_id=2 device.hostname=$may | top 10 user.name', size: {w: 6, h: 3}}
`

// discard là sổ kiểm toán bỏ đi: bài đo đường kho, không đo PostgreSQL.
type discard struct{}

// Record không làm gì.
func (discard) Record(context.Context, audit.Entry) error { return nil }

// scanned đứng thay việc nền duplicate-scan: nó vừa xét xong 30 giây trước và không thấy giờ nào có bản trùng, là trạng
// thái thường ngày của một bản cài. Nhờ vậy câu gom đi đường đếm thẳng như api thật (app.targets dựng kho bằng
// ForSearch); không có mốc thì mọi câu bỏ trùng cả khoảng và số đo chậm hơn hẳn bản chạy thật.
type scanned struct{}

// DuplicateMarks trả mốc đã xét là 30 giây trước, không giờ nào bẩn.
func (scanned) DuplicateMarks(context.Context, time.Time, time.Time) (time.Time, []time.Time, error) {
	return time.Now().Add(-30 * time.Second), nil, nil
}

// rows đọc SIEM_BENCH_ROWS, mặc định 10 triệu.
func rows(t *testing.T) int {
	t.Helper()
	v := os.Getenv("SIEM_BENCH_ROWS")
	if v == "" {
		return 10_000_000
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1000 {
		t.Fatalf("SIEM_BENCH_ROWS = %q: muốn số từ 1000", v)
	}
	return n
}

// seed ghi n sự kiện trải đều 24 giờ qua vào db, theo lô: bốn dạng nguồn, 50.000 địa chỉ, 2.000 tài khoản, 70% đăng
// nhập hỏng, như dữ liệu đo tìm kiếm.
func seed(t *testing.T, db string, n int) {
	t.Helper()
	const batch = 500_000
	for start := 0; start < n; start += batch {
		testkit.ClickHouseExec(t, fmt.Sprintf(`INSERT INTO %s.events
(event_id, source_id, source_auth, time, received_at, ingest_time, class_uid, category_uid, activity_id, type_uid, severity_id, status_id,
 ocsf_version, parser, parser_version, storage_class, expires_at, user_name, src_ip, src_port, dst_ip, dst_port, device_hostname, raw_data, partition, offset)
WITH number AS n, now64(3) - toIntervalMillisecond(intDiv(n * 86000000, %d) + 1000) AS at, n %% 10 AS kind,
     multiIf(kind < 4, 3002, kind < 7, 4002, kind < 9, 4001, 1007) AS class,
     multiIf(kind < 4, 'bastion', kind < 6, 'web-01', kind < 7, 'web-02', kind < 9, 'fw-01', 'win-01') AS src,
     if(cityHash64(n, 1) %% 10 = 0, cityHash64(n, 2) %% 100, cityHash64(n, 3) %% 50000) AS host_no,
     concat(toString(11 + intDiv(host_no, 256) %% 200), '.', toString(host_no %% 256), '.', toString(intDiv(host_no, 7) %% 256), '.', toString(1 + host_no %% 250)) AS ip,
     if(cityHash64(n, 4) %% 8 = 0, ['root', 'admin', 'deploy'][1 + cityHash64(n, 5) %% 3], concat('user', toString(cityHash64(n, 6) %% 2000))) AS who,
     toUInt16(1024 + cityHash64(n, 7) %% 60000) AS port, cityHash64(n, 8) %% 10 < 7 AS failed
SELECT sipHash128(n), src, 'token', at, at, at, class, intDiv(class, 1000), 1, class * 100 + 1, 1, if(failed, 2, 1),
     '1.3.0', 'bench', '1', 1, now() + INTERVAL 7 DAY, who, toIPv6(concat('::ffff:', ip)), port,
     toIPv6(concat('::ffff:10.0.', toString(cityHash64(n, 13) %% 16), '.', toString(1 + cityHash64(n, 14) %% 250))),
     toUInt16([22, 80, 443, 3389, 8080][1 + cityHash64(n, 15) %% 5]), src,
     concat(src, ' sshd: ', if(failed, 'Failed', 'Accepted'), ' password for ', who, ' from ', ip, ' port ', toString(port)), toUInt16(n %% 12), n
FROM numbers(%d, %d)`, db, n, start, min(batch, n-start)))
	}
}

// TestBenchDashboard đo một lượt mở lạnh và một lượt mở lại, rồi in thời gian của từng ô.
func TestBenchDashboard(t *testing.T) {
	db := chtest.Database(t)
	n := rows(t)
	start := time.Now()
	seed(t, db, n)
	t.Logf("nạp %d sự kiện mất %v", n, time.Since(start).Round(time.Second))

	client, err := chquery.OpenLazy(chtest.Config(db, "siem_search"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	kept := storage.NewEvents(client)
	store := query.Store{Scanner: kept, Aggregator: kept.ForSearch(scanned{})}
	p, err := dashboard.Parse([]byte(page))
	if err != nil {
		t.Fatal(err)
	}
	limits := search.DefaultLimits(install.Single)
	who := auth.UserPrincipal(auth.User{Login: "do"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true))

	// Mỗi lượt một Service mới, nên lượt nào cũng lạnh ở siem-go; bộ nhớ đệm trang của ClickHouse và hệ điều hành thì ấm
	// từ lượt thứ hai, như khi người trực mở trang lần nữa trong ngày.
	for round := 1; round <= 3; round++ {
		reg := prometheus.NewRegistry()
		svc, err := dashboard.New(dashboard.Config{
			Pages: []dashboard.Page{p}, Reader: search.Reader{Store: store, Limits: limits},
			Audit: discard{}, Lane: max(1, limits.Running-1), Log: slog.New(slog.NewTextHandler(os.Stderr, nil)), Metrics: reg,
		})
		if err != nil {
			t.Fatal(err)
		}
		opened := time.Now()
		var res dashboard.Result
		for {
			res, err = svc.View(t.Context(), who, dashboard.Request{Page: "do"}, dashboard.Origin{})
			if err != nil {
				t.Fatal(err)
			}
			pending := false
			for _, panel := range res.Panels {
				pending = pending || panel.State == dashboard.StatePending
			}
			if !pending {
				break
			}
		}
		took := time.Since(opened)
		for _, panel := range res.Panels {
			if panel.State != dashboard.StateDone {
				t.Errorf("ô %q: %s %s %s", panel.Spec.Title, panel.State, panel.ErrorCode, panel.ErrorText)
			}
		}
		again := time.Now()
		if _, err := svc.View(t.Context(), who, dashboard.Request{Page: "do"}, dashboard.Origin{}); err != nil {
			t.Fatal(err)
		}
		t.Logf("lượt %d: mở lạnh %v, mở lại %v", round, took.Round(time.Millisecond), time.Since(again).Round(time.Microsecond))
		svc.Close()
	}
	perPanel(t, store, p, limits, who)
}

// perPanel chạy từng ô một mình và in thời gian của nó, để biết ô nào chậm.
func perPanel(t *testing.T, store query.Store, p dashboard.Page, limits search.Limits, who auth.Principal) {
	t.Helper()
	reader := search.Reader{Store: store, Limits: limits}
	for _, spec := range p.Panels {
		plan, err := query.CompileWith(spec.Query, map[string]string{"may": ""})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		table, err := reader.Read(t.Context(), who, plan.At(now, time.UTC), query.TimeRange{From: now.Add(-24 * time.Hour), To: now})
		if err != nil {
			t.Errorf("ô %q: %v", spec.Title, err)
			continue
		}
		t.Logf("  %-28s %8v  %d dòng, %s, cờ %v", spec.Title, time.Since(now).Round(time.Millisecond), len(table.Rows), table.Path, table.Flags)
	}
}
