//go:build integration

package ingest_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/mini-siem/gen/siem/ingest/v1"
	"github.com/duongbui234/mini-siem/internal/ids"
	"github.com/duongbui234/mini-siem/internal/ingest"
	"github.com/duongbui234/mini-siem/internal/platform/config"
	"github.com/duongbui234/mini-siem/internal/platform/health"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/internal/tenant/tenanttest"
)

// Seam (spec Phase 1, Testing Decisions): vào là socket TLS, ra là ingest.raw và bộ đếm Ack.
// Bản ghi do test tự sinh theo đúng dạng RFC 5424 của loggen (tenant tự khai trong
// [siem@32473 …], TD-02); loggen gửi TLS thật thuộc ticket 01 và E2E ticket 10.

// source là một dòng của Registry YAML trong test.
type source struct {
	tenant, id string
	cert       testkit.Pair
}

type gateway struct {
	*ingest.Gateway
	reg  *prometheus.Registry
	addr string
	ca   string // CA của chứng chỉ máy chủ, cho client
}

// options là phần cấu hình gateway mà từng test đổi.
type options struct {
	topic      string
	queueBytes int64    // 0: mặc định 8 MiB
	brokers    []string // nil: Kafka của lab
}

// startGateway chạy gateway ghi vào o.topic, dừng và đóng khi test xong.
func startGateway(t *testing.T, pki *testkit.PKI, o options, sources ...source) *gateway {
	t.Helper()
	var y strings.Builder
	y.WriteString("storage_classes:\n  - {storage_class: 0, name: standard-30d, hot_days: 7, retention_days: 30}\ntenants:\n")
	byTenant := map[string][]source{}
	var order []string
	for _, s := range sources {
		if _, ok := byTenant[s.tenant]; !ok {
			order = append(order, s.tenant)
		}
		byTenant[s.tenant] = append(byTenant[s.tenant], s)
	}
	for _, tn := range order {
		fmt.Fprintf(&y, "  - tenant_id: %s\n    storage_class: 0\n    eps_limit: 5000\n    sources:\n", tn)
		for _, s := range byTenant[tn] {
			fmt.Fprintf(&y, "      - {source_id: %s, kind: linux-syslog, allowed_channels: [syslog_tls], parser: sshd, cert_fingerprint_sha256: %q}\n",
				s.id, s.cert.Fingerprint)
		}
	}
	registry := filepath.Join(t.TempDir(), "registry.yaml")
	if err := os.WriteFile(registry, []byte(y.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	server := pki.Server(t)
	if o.brokers == nil {
		o.brokers = testkit.KafkaBrokers()
	}
	cfg := config.Config{
		Kafka: config.Kafka{Brokers: o.brokers},
		Ingest: config.Ingest{
			ListenAddr: "127.0.0.1:0", TLSCert: server.CertFile, TLSKey: server.KeyFile, ClientCA: pki.CAFile,
			RegistryFile: registry, Topic: o.topic, QueueBytes: o.queueBytes, GatewayID: "gw-test",
		},
	}
	reg := prometheus.NewRegistry()
	log := slog.New(slog.NewTextHandler(t.Output(), &slog.HandlerOptions{Level: slog.LevelDebug}))
	gw, err := ingest.New(t.Context(), cfg, log, reg)
	if err != nil {
		t.Fatalf("ingest.New: %v", err)
	}
	ready := make(chan struct{})
	probe := health.NewChecker(func() { close(ready) }).Probe("ingest-gateway")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gw.Run(ctx, probe) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run khi tắt: %v", err)
		}
		_ = gw.Close(context.Background())
	})
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run trả về trước khi sẵn sàng: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("gateway không sẵn sàng sau 10 s")
	}
	return &gateway{Gateway: gw, reg: reg, addr: gw.Addr().String(), ca: pki.CAFile}
}

// dial mở kết nối TLS tới gateway bằng chứng chỉ client (nil: không trình chứng chỉ).
func (g *gateway) dial(t *testing.T, client *testkit.Pair) (*tls.Conn, error) {
	t.Helper()
	caPEM, err := os.ReadFile(g.ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if client != nil {
		pair, err := tls.LoadX509KeyPair(client.CertFile, client.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	d := tls.Dialer{Config: cfg}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", g.addr)
	if err != nil {
		return nil, err
	}
	tc := c.(*tls.Conn)
	t.Cleanup(func() { _ = tc.Close() })
	return tc, nil
}

// acked là tổng bộ đếm đã nhận của tenant, mọi giờ.
func (g *gateway) acked(tenant string) uint64 {
	var n uint64
	for k, v := range g.Counter().Snapshot() {
		if k.Tenant == tenant {
			n += v
		}
	}
	return n
}

// waitAcked chờ bộ đếm của tenant đạt want, có hạn.
func (g *gateway) waitAcked(t *testing.T, tenant string, want uint64, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for g.acked(tenant) < want {
		if time.Now().After(deadline) {
			t.Fatalf("bộ đếm đã nhận của %s = %d sau %v, muốn %d", tenant, g.acked(tenant), within, want)
		}
		time.Sleep(50 * time.Millisecond) // thăm dò có hạn: bộ đếm tăng trong callback của Kafka
	}
	if got := g.acked(tenant); got != want {
		t.Fatalf("bộ đếm đã nhận của %s = %d, muốn %d", tenant, got, want)
	}
}

// metric trả giá trị của metric name có đủ các nhãn labels (0 nếu chưa có).
func (g *gateway) metric(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	fams, err := g.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
	next:
		for _, m := range f.GetMetric() {
			for _, lp := range m.GetLabel() {
				if want, ok := labels[lp.GetName()]; ok && want != lp.GetValue() {
					continue next
				}
			}
			switch {
			case m.GetCounter() != nil:
				return m.GetCounter().GetValue()
			case m.GetGauge() != nil:
				return m.GetGauge().GetValue()
			}
		}
	}
	return 0
}

// consume đọc đúng n bản ghi của topic, rồi kiểm không còn bản ghi thừa.
func consume(t *testing.T, topic string, n int) []*kgo.Record {
	t.Helper()
	cl, err := kgo.NewClient(kgo.SeedBrokers(testkit.KafkaBrokers()...), kgo.ConsumeTopics(topic),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	var out []*kgo.Record
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for len(out) < n {
		fs := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			t.Fatalf("đọc %s: có %d bản ghi sau 60 s, muốn %d", topic, len(out), n)
		}
		fs.EachError(func(_ string, _ int32, err error) { t.Fatalf("fetch %s: %v", topic, err) })
		out = append(out, fs.Records()...)
	}
	extraCtx, cancelExtra := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelExtra()
	if extra := cl.PollFetches(extraCtx).Records(); len(extra) > 0 || len(out) != n {
		t.Fatalf("topic %s có %d bản ghi, muốn đúng %d", topic, len(out)+len(extra), n)
	}
	return out
}

func decode(t *testing.T, r *kgo.Record) *ingestv1.RawRecord {
	t.Helper()
	var rec ingestv1.RawRecord
	if err := proto.Unmarshal(r.Value, &rec); err != nil {
		t.Fatalf("giải mã RawRecord: %v", err)
	}
	return &rec
}

// syslog dựng bản ghi RFC 5424 dạng loggen, tự khai tenant claimed trong STRUCTURED-DATA.
func syslog(claimed string, i int, padTo int) []byte {
	msg := fmt.Sprintf(`<86>1 2026-12-13T10:00:00.000000Z acme-bastion-01 sshd 2211 - [siem@32473 tenant=%q] Failed password for root from 45.9.1.2 port %d ssh2`,
		claimed, 40000+i)
	if pad := padTo - len(msg); pad > 0 {
		msg += " " + strings.Repeat("x", pad-1)
	}
	return []byte(msg)
}

func octet(msg []byte) []byte { return append([]byte(fmt.Sprintf("%d ", len(msg))), msg...) }

// Syslog TLS → ingest.raw: đúng số bản ghi, đúng tenant của chứng chỉ, event_id theo công thức,
// bộ đếm Ack bằng số bản ghi trong topic (F-04). Bản ghi 7 tự khai globex nhưng chứng chỉ là
// acme: bản ghi thuộc acme, tenant_hint giữ globex để đối chiếu (T-01).
func TestGateway_SyslogTLSToIngestRaw_T01(t *testing.T) {
	t.Parallel()
	const n = 100
	const mismatchAt, truncatedAt = 7, 42
	topic := testkit.Topic(t, 3)
	pki := testkit.NewPKI(t)
	acme := pki.Client(t, "acme-web01", time.Now().Add(24*time.Hour))
	globex := pki.Client(t, "globex-web01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"acme", "web01", acme}, source{"globex", "web01", globex})

	conn, err := gw.dial(t, &acme)
	if err != nil {
		t.Fatalf("dial acme: %v", err)
	}
	var stream bytes.Buffer
	for i := range n {
		claimed, size := "acme", 0
		switch i {
		case mismatchAt:
			claimed = "globex"
		case truncatedAt:
			size = 70 << 10
		}
		msg := syslog(claimed, i, size)
		if i%2 == 0 {
			stream.Write(octet(msg)) // trộn octet-counting và LF trong một kết nối
		} else {
			stream.Write(append(msg, '\n'))
		}
	}
	if _, err := conn.Write(stream.Bytes()); err != nil {
		t.Fatalf("gửi: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	gw.waitAcked(t, "acme", n, 30*time.Second)
	recs := consume(t, topic, n)
	acmeID := tenanttest.New(t, "acme")
	seen := map[uint64]bool{}
	for _, kr := range recs {
		r := decode(t, kr)
		if string(kr.Key) != "acme|web01" || r.GetTenantId() != "acme" || r.GetSourceId() != "web01" {
			t.Fatalf("bản ghi %d: khoá %q tenant %q nguồn %q, muốn acme|web01", r.GetRecordIndex(), kr.Key, r.GetTenantId(), r.GetSourceId())
		}
		i := r.GetRecordIndex()
		seen[i] = true
		want, err := ids.SyslogEventID(acmeID, "web01", r.GetConnectionId(), i)
		if err != nil || !bytes.Equal(r.GetEventId(), want[:]) {
			t.Errorf("bản ghi %d: event_id %x, muốn %s", i, r.GetEventId(), want)
		}
		if r.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_TLS || r.GetGatewayId() != "gw-test" || r.GetIngestAttemptId() == "" || r.GetReceivedAt() == nil {
			t.Errorf("bản ghi %d: thiếu trường envelope: %v", i, r)
		}
		wantHint := "acme"
		if i == mismatchAt {
			wantHint = "globex"
		}
		if r.GetTenantHint() != wantHint {
			t.Errorf("bản ghi %d: tenant_hint %q, muốn %q", i, r.GetTenantHint(), wantHint)
		}
		if i == truncatedAt {
			if !r.GetTruncated() || len(r.GetPayload()) != 64<<10 || r.GetOriginalSize() != 70<<10 {
				t.Errorf("bản ghi %d: truncated %v, %d byte, original_size %d; muốn cắt còn 64 KiB từ 70 KiB",
					i, r.GetTruncated(), len(r.GetPayload()), r.GetOriginalSize())
			}
		} else if want := syslog(wantHint, int(i&0xffff), 0); !bytes.Equal(r.GetPayload(), want) || r.GetTruncated() {
			t.Errorf("bản ghi %d: payload khác bản đã gửi", i)
		}
	}
	if len(seen) != n {
		t.Errorf("có %d record_index khác nhau, muốn %d", len(seen), n)
	}
	if got := gw.acked("globex"); got != 0 {
		t.Errorf("bộ đếm của globex = %d, muốn 0: nội dung tự khai không được gán tenant (T-01)", got)
	}
	checks := []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"siem_ingest_tenant_mismatch_total", map[string]string{"tenant": "acme"}, 1},
		{"siem_ingest_truncated_total", map[string]string{"tenant": "acme"}, 1},
		{"siem_ingest_records_total", map[string]string{"tenant": "acme", "channel": "CHANNEL_SYSLOG_TLS"}, n},
	}
	for _, c := range checks {
		if got := gw.metric(t, c.name, c.labels); got != c.want {
			t.Errorf("%s%v = %v, muốn %v", c.name, c.labels, got, c.want)
		}
	}
}

// Điểm hỏng: chứng chỉ lạ, hết hạn, không do CA ingest ký, hoặc không có chứng chỉ thì kết nối
// bị từ chối và không bản ghi nào vào ingest.raw (06-4 mục 2, 3; user story 4).
func TestGateway_RejectsCertificates(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	foreign := testkit.NewPKI(t)
	expired := pki.Client(t, "expired", time.Now().Add(-time.Hour))
	stranger := pki.Client(t, "stranger", time.Now().Add(24*time.Hour))
	other := foreign.Client(t, "foreign", time.Now().Add(24*time.Hour))
	// expired và foreign có trong Registry: bị chặn ở bắt tay, không phải ở tra cứu.
	gw := startGateway(t, pki, options{topic: topic}, source{"acme", "web01", expired}, source{"acme", "web02", other})

	tests := []struct {
		name   string
		client *testkit.Pair
		reason string
	}{
		{name: "chứng chỉ hết hạn", client: &expired, reason: "tls_handshake"},
		{name: "chứng chỉ do CA khác ký", client: &other, reason: "tls_handshake"},
		{name: "không có chứng chỉ", client: nil, reason: "tls_handshake"},
		{name: "chứng chỉ hợp lệ nhưng không có trong Registry", client: &stranger, reason: "unknown_identity"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := gw.metric(t, "siem_ingest_rejected_total", map[string]string{"reason": tt.reason})
			conn, err := gw.dial(t, tt.client)
			if err == nil {
				// TLS 1.3: client xong bắt tay trước khi máy chủ kiểm chứng chỉ client;
				// từ chối hiện ra ở lần đọc kế tiếp.
				_, _ = conn.Write(octet(syslog("acme", 0, 0)))
				_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				if _, err = conn.Read(make([]byte, 1)); err == nil {
					t.Fatal("kết nối vẫn mở, muốn bị gateway đóng")
				}
				if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
					t.Fatal("gateway không đóng kết nối sau 10 s")
				}
			}
			deadline := time.Now().Add(5 * time.Second)
			for gw.metric(t, "siem_ingest_rejected_total", map[string]string{"reason": tt.reason}) != before+1 {
				if time.Now().After(deadline) {
					t.Fatalf("siem_ingest_rejected_total{reason=%q} không tăng", tt.reason)
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	if diff := cmp.Diff(0, len(gw.Counter().Snapshot())); diff != "" {
		t.Errorf("bộ đếm đã nhận có ô khi mọi kết nối bị từ chối (-muốn +nhận):\n%s", diff)
	}
}

// Kafka không tới được thì gateway ngừng đọc socket: nguồn bị chặn ghi, hàng đợi không vượt
// giới hạn, bộ đếm không tăng. Kafka tới được trở lại thì mọi bản ghi tới đích, không mất bản
// nào (06-4 mục 6; user story 8, 9).
//
// Lab Kafka dùng chung nên không dừng broker được. Gateway nối Kafka qua proxy của test: proxy
// "chết" thì client không lấy được metadata, bản ghi nằm chờ và được thử lại; proxy "sống" thì
// chuyển tới broker thật. (Thử min.insync.replicas lớn hơn số bản sao trên topic riêng: Kafka
// 4.4 vẫn nhận produce acks=all, không giả được Kafka dừng.)
func TestGateway_KafkaDownStopsReading(t *testing.T) {
	t.Parallel()
	const n = 10000
	const recSize = 4 << 10
	const queueBytes = 64 << 10
	topic := testkit.Topic(t, 3)
	proxy := newKafkaProxy(t, testkit.KafkaBrokers()[0])
	pki := testkit.NewPKI(t)
	acme := pki.Client(t, "acme-web01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic, queueBytes: queueBytes, brokers: []string{proxy.addr}},
		source{"acme", "web01", acme})

	conn, err := gw.dial(t, &acme)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var written atomic.Int64
	writeErr := make(chan error, 1)
	go func() {
		for i := range n {
			if _, err := conn.Write(octet(syslog("acme", i, recSize))); err != nil {
				writeErr <- err
				return
			}
			written.Add(1)
		}
		writeErr <- conn.CloseWrite()
	}()

	// Chờ nguồn bị chặn: số bản ghi đã ghi đứng yên 3 s.
	last, still, deadline := int64(-1), time.Now(), time.Now().Add(90*time.Second)
	for time.Since(still) < 3*time.Second {
		if time.Now().After(deadline) {
			t.Fatalf("nguồn không bị chặn sau 90 s: đã ghi %d/%d bản ghi", written.Load(), n)
		}
		if w := written.Load(); w != last {
			last, still = w, time.Now()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last >= n {
		t.Fatalf("nguồn ghi hết %d bản ghi khi Kafka không nhận: gateway vẫn đọc socket (acked %d, queue %v)", n,
			gw.acked("acme"), gw.metric(t, "siem_ingest_queue_bytes", map[string]string{"tenant": "acme"}))
	}
	if got := gw.acked("acme"); got != 0 {
		t.Errorf("bộ đếm đã nhận = %d khi Kafka không xác nhận gì, muốn 0", got)
	}
	if q := gw.metric(t, "siem_ingest_queue_bytes", map[string]string{"tenant": "acme"}); q > queueBytes {
		t.Errorf("hàng đợi của acme = %v byte, muốn ≤ %d (không đệm vô hạn)", q, queueBytes)
	}
	t.Logf("Kafka dừng: nguồn bị chặn sau %d/%d bản ghi", last, n)

	proxy.up.Store(true) // Kafka tới được trở lại
	select {
	case err := <-writeErr:
		if err != nil {
			t.Fatalf("nguồn ghi sau khi Kafka hồi phục: %v", err)
		}
	case <-time.After(120 * time.Second):
		t.Fatalf("nguồn vẫn bị chặn 120 s sau khi Kafka hồi phục: đã ghi %d/%d", written.Load(), n)
	}
	gw.waitAcked(t, "acme", n, 120*time.Second)
	seen := make(map[uint64]bool, n)
	for _, kr := range consume(t, topic, n) {
		seen[decode(t, kr).GetRecordIndex()] = true
	}
	if len(seen) != n {
		t.Errorf("ingest.raw có %d record_index khác nhau, muốn %d: mất bản ghi", len(seen), n)
	}
}

// kafkaProxy là cửa duy nhất của gateway tới Kafka: khi up là false, mọi kết nối bị đóng ngay.
type kafkaProxy struct {
	addr string
	up   atomic.Bool
}

func newKafkaProxy(t *testing.T, target string) *kafkaProxy {
	t.Helper()
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &kafkaProxy{addr: l.Addr().String()}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = l.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if !p.up.Load() {
				_ = c.Close()
				continue
			}
			wg.Go(func() { pipe(c, target) })
		}
	})
	return p
}

// pipe nối c với target tới khi một phía đóng, rồi đóng cả hai và chờ hai chiều chép xong.
func pipe(c net.Conn, target string) {
	var d net.Dialer
	up, err := d.Dial("tcp", target)
	if err != nil {
		_ = c.Close()
		return
	}
	var wg sync.WaitGroup
	done := make(chan struct{}, 2) // mỗi chiều chép báo một lần
	wg.Go(func() { _, _ = io.Copy(up, c); done <- struct{}{} })
	wg.Go(func() { _, _ = io.Copy(c, up); done <- struct{}{} })
	<-done
	_ = c.Close()
	_ = up.Close()
	wg.Wait()
}
