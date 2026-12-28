//go:build integration

package monitor_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
)

// Seam: ReportCerts đúng như ingest (siem_app) và api (siem_api) gọi, rồi việc `certs` trong vòng việc nền thật.

// certBench là bench cùng việc `certs` và một danh bạ nguồn giả.
type certBench struct {
	*bench
}

// report ghi một cổng của tiến trình instance như nó đang đưa: chứng chỉ còn left, và khi problem khác rỗng thì tệp đã
// hỏng được brokenFor.
func (b certBench) report(t *testing.T, db *pgxpool.Pool, instance string, port tlsconf.Port, left time.Duration, problem string, brokenFor time.Duration) {
	t.Helper()
	status := tlsconf.Status{NotAfter: time.Now().Add(left), Problem: problem}
	if problem != "" {
		status.ProblemSince = time.Now().Add(-brokenFor)
	}
	if err := monitor.ReportCerts(t.Context(), db, instance, []tlsconf.PortStatus{{Port: port, Status: status}}); err != nil {
		t.Fatalf("ReportCerts: %v", err)
	}
}

// TestCertsJob_Thresholds: còn dưới 21 ngày là sự cố, dưới 3 ngày là gấp, hết hạn thì nói nguồn nào đang bị từ chối; tệp
// không khớp quá 5 phút là sự cố nhẹ. Tiến trình thôi ghi thì dòng cuối của cổng đó còn nói thay: sự cố không tự đóng
// đúng lúc tiến trình chết (INV-06).
func TestCertsJob_Thresholds(t *testing.T) {
	t.Parallel()
	b := certBench{newBench(t)}
	job := monitor.CertsJob(monitor.CertsConfig{DB: b.app, Senders: func(_ context.Context, port tlsconf.Port) ([]string, error) {
		if port == tlsconf.PortSyslogTLS {
			return []string{"db-01", "web-01"}, nil
		}
		return nil, nil
	}})
	texts := map[string]string{}
	step := func(what string, list ...string) {
		t.Helper()
		keys, err := b.run(t, job)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		want(t, what, keys, list...)
		s, err := lease.ReadStatus(t.Context(), b.admin, monitor.CertsJobName)
		if err != nil {
			t.Fatal(err)
		}
		clear(texts)
		for _, p := range s.Problems {
			texts[p.Key] = p.Text
		}
	}
	says := func(key string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(texts[key], part) {
				t.Errorf("câu của %s = %q, muốn có %q", key, texts[key], part)
			}
		}
	}
	const day = 24 * time.Hour

	step("chưa ai ghi")
	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 100*day, "", 0)
	b.report(t, b.api, "api-1", tlsconf.PortWeb, 100*day, "", 0)
	step("còn 100 ngày")
	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 21*day+time.Hour, "", 0)
	step("còn hơn ba tuần")
	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 20*day+time.Hour, "", 0)
	step("còn 20 ngày", "cert-expiry:ingest_http")
	says("cert-expiry:ingest_http", "còn 20 ngày")
	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 2*day+time.Hour, "", 0)
	b.report(t, b.app, "ingest-1", tlsconf.PortSyslogTLS, -time.Hour, "", 0)
	step("còn 2 ngày và đã hết hạn", "cert-expiry:ingest_http!", "cert-expiry:syslog_tls!")
	says("cert-expiry:syslog_tls", "đã hết hạn", "db-01, web-01")

	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 100*day, "", 0)
	b.report(t, b.app, "ingest-1", tlsconf.PortSyslogTLS, 100*day, "", 0)
	step("đã cấp lại")
	b.report(t, b.api, "api-1", tlsconf.PortWeb, 100*day, "certificate x and private key y: tls: private key does not match public key", 4*time.Minute)
	step("tệp lệch 4 phút")
	b.report(t, b.api, "api-1", tlsconf.PortWeb, 100*day, "certificate x and private key y: tls: private key does not match public key", 6*time.Minute)
	step("tệp lệch 6 phút", "cert-file:web")
	says("cert-file:web", "private key does not match", "api-1")
	// Một câu dài hơn cột cho phép, cắt giữa một chữ nhiều byte, vẫn ghi được.
	b.report(t, b.api, "api-1", tlsconf.PortWeb, 100*day, strings.Repeat("lỗi ", 300), 6*time.Minute)
	step("câu quá dài", "cert-file:web")
	b.report(t, b.api, "api-1", tlsconf.PortWeb, 100*day, "", 0)
	step("tệp đã khớp")

	// Tiến trình ghi lần cuối 11 phút trước, không còn ai khác ghi cổng đó: dòng đó vẫn được đọc.
	b.report(t, b.app, "ingest-1", tlsconf.PortIngestHTTP, 2*day+time.Hour, "", 0)
	b.exec(t, "UPDATE siem.cert_status SET seen_at = now() - interval '11 minutes' WHERE instance = 'ingest-1' AND port = 'ingest_http'")
	step("tiến trình thôi ghi", "cert-expiry:ingest_http!")
	// Có tiến trình khác ghi cổng đó với chứng chỉ mới: dòng cũ không còn nói về bây giờ.
	b.report(t, b.app, "ingest-2", tlsconf.PortIngestHTTP, 100*day, "", 0)
	step("tiến trình mới đã thay")

	b.exec(t, "UPDATE siem.cert_status SET seen_at = now() - interval '25 hours' WHERE instance = 'ingest-1'")
	step("sau một ngày")
	rows, err := b.admin.Query(t.Context(), "SELECT instance || '/' || port FROM siem.cert_status ORDER BY 1")
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		left = append(left, s)
	}
	if diff := cmp.Diff([]string{"api-1/web", "ingest-2/ingest_http"}, left); diff != "" {
		t.Errorf("dòng còn lại (-muốn +được):\n%s", diff)
	}
}
