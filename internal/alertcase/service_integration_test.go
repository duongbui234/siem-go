//go:build integration

package alertcase_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/alertcase"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/tenant/tenanttest"
)

// Seam: target alert-case trên Kafka và PostgreSQL thật của lab: vào là topic
// alert, ra là GET /v1/alerts và offset đã commit. Test produce Alert đúng như Emitter sẽ làm.

const (
	acmeToken   = "integration-only-acme-token-0123456789"
	globexToken = "integration-only-globex-token-01234567"
	waitLimit   = 30 * time.Second
)

// syncBuffer để đọc log khi target còn đang ghi.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// target là một alert-case đang chạy.
type target struct {
	cfg    alertcase.Config
	url    string
	done   chan error
	cancel context.CancelFunc
	ready  http.Handler // /readyz
	reg    *prometheus.Registry
	logs   *syncBuffer
}

func startTarget(t *testing.T, cfg alertcase.Config) *target {
	t.Helper()
	tg := &target{cfg: cfg, done: make(chan error, 1), reg: prometheus.NewRegistry(), logs: &syncBuffer{}}
	log := slog.New(slog.NewJSONHandler(tg.logs, nil))
	svc, err := alertcase.New(t.Context(), cfg, log, tg.reg)
	if err != nil {
		t.Fatalf("alertcase.New: %v", err)
	}
	checker := health.NewChecker(nil)
	tg.ready = checker.Handler()
	probe := checker.Probe("alert-case")
	ctx, cancel := context.WithCancel(t.Context())
	tg.cancel = cancel
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		err := svc.Run(ctx, probe)
		closeCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), waitLimit)
		defer stop()
		if cerr := svc.Close(closeCtx); cerr != nil {
			t.Errorf("Close: %v", cerr)
		}
		tg.done <- err
	}()
	t.Cleanup(func() { cancel(); <-stopped })
	eventually(t, "target sẵn sàng", func() bool { return tg.readyz() == http.StatusOK })
	tg.url = "http://" + svc.Addr().String()
	return tg
}

// stop tắt target và trả lỗi của Run.
func (tg *target) stop(t *testing.T) error {
	t.Helper()
	tg.cancel()
	return tg.wait(t)
}

func (tg *target) wait(t *testing.T) error {
	t.Helper()
	select {
	case err := <-tg.done:
		return err
	case <-time.After(waitLimit):
		t.Fatalf("target không dừng sau %s; log:\n%s", waitLimit, tg.logs)
		return nil
	}
}

func (tg *target) readyz() int {
	w := httptest.NewRecorder()
	tg.ready.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	return w.Code
}

type alertView struct {
	AlertID  string `json:"alert_id"`
	TenantID string `json:"tenant_id"`
	RuleName string `json:"rule_name"`
	HitCount int    `json:"hit_count"`
}

func (tg *target) get(t *testing.T, token, query string) (int, []alertView) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tg.url+"/v1/alerts"+query, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/alerts: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("đọc phản hồi: %v", err)
	}
	var body struct {
		Alerts []alertView `json:"alerts"`
	}
	if err := json.Unmarshal(b, &body); err != nil {
		t.Fatalf("phản hồi không phải JSON: %v: %s", err, b)
	}
	return resp.StatusCode, body.Alerts
}

// counters trả mọi bộ đếm siem_alert_* của target, cộng qua các nhãn.
func (tg *target) counters(t *testing.T) map[string]float64 {
	t.Helper()
	families, err := tg.reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if name := f.GetName(); strings.HasPrefix(name, "siem_alert_") && strings.HasSuffix(name, "_total") {
			for _, m := range f.GetMetric() {
				out[name] += m.GetCounter().GetValue()
			}
		}
	}
	return out
}

// samples trả giá trị của một metric theo giá trị nhãn label; histogram thì là số lần quan sát.
func (tg *target) samples(t *testing.T, metric, label string) map[string]float64 {
	t.Helper()
	families, err := tg.reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	out := map[string]float64{}
	for _, f := range families {
		if f.GetName() != metric {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == label {
					out[l.GetValue()] = m.GetGauge().GetValue() + m.GetCounter().GetValue() + float64(m.GetHistogram().GetSampleCount())
				}
			}
		}
	}
	return out
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(waitLimit); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("quá %s mà chưa: %s", waitLimit, what)
		}
	}
}

// env là hạ tầng riêng của một test: database đã migrate, topic và group tên ngẫu nhiên.
type env struct {
	admin logging.Secret // DSN quản trị
	cfg   alertcase.Config
	prod  *kafkax.Producer
	adm   *kadm.Client
}

// newEnv dựng phần riêng của một bài: database PostgreSQL đã migrate, topic cảnh báo partitions
// partition, nhóm đọc tên ngẫu nhiên, và một producer để bài tự đặt cảnh báo vào topic. Mọi thứ được
// dọn bằng t.Cleanup.
func newEnv(t *testing.T, partitions int32) *env {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, admin)
	kafka := kafkax.Config{Brokers: testkit.KafkaBrokers()}
	prod, err := kafkax.NewProducer(kafka)
	if err != nil {
		t.Fatalf("NewProducer: %v", err)
	}
	t.Cleanup(prod.Close)
	return &env{
		admin: admin, prod: prod, adm: testkit.Admin(t),
		cfg: alertcase.Config{
			Kafka:       kafka,
			Install:     identity,
			Gate:        testkit.InstallGate(),
			PostgresDSN: testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword),
			ListenAddr:  "127.0.0.1:0",
			APIToken:    acmeToken, APITenant: "acme",
			Topic: testkit.Topic(t, partitions), Group: testkit.Name(t, "alert-case"),
		},
	}
}

func (e *env) produce(t *testing.T, recs ...*kgo.Record) {
	t.Helper()
	for _, r := range recs {
		r.Topic = e.cfg.Topic
	}
	if err := e.prod.ProduceSync(t.Context(), recs...); err != nil {
		t.Fatalf("ProduceSync: %v", err)
	}
}

// committed trả tổng offset đã commit của group trên topic: bằng số bản ghi đã xong khi đọc từ đầu.
func (e *env) committed(t *testing.T, group string) int64 {
	t.Helper()
	offsets, err := e.adm.FetchOffsets(t.Context(), group)
	if err != nil {
		t.Fatalf("FetchOffsets: %v", err)
	}
	var n int64
	offsets.Each(func(o kadm.OffsetResponse) {
		if o.Topic == e.cfg.Topic {
			n += o.At
		}
	})
	return n
}

// alertRecord dựng bản ghi như Emitter: alert_id và signal_id tính bằng gói ids.
func alertRecord(t *testing.T, slug, entity string, window, signal time.Time, edit ...func(*alertv1.Alert)) *kgo.Record {
	t.Helper()
	tn := tenanttest.New(t, slug)
	alertID, err := ids.LegacyAlertID(tn, "ssh-bruteforce", 3, entity, window)
	if err != nil {
		t.Fatalf("NewAlertID: %v", err)
	}
	signalID, err := ids.NewSignalID(tn, "ssh-bruteforce", 3, entity, signal.UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatalf("NewSignalID: %v", err)
	}
	a := &alertv1.Alert{
		SchemaVersion: 1, AlertId: alertID, TenantId: slug, InstallId: testkit.InstallID[:],
		RuleId: "ssh-bruteforce", RuleVersion: 3, RuleName: "SSH brute force (" + slug + ")",
		Severity: alertv1.Severity_SEVERITY_HIGH, EntityKey: entity,
		WindowStart: timestamppb.New(window), WindowEnd: timestamppb.New(window.Add(2 * time.Minute)),
		FirstEventTime: timestamppb.New(signal), LastEventTime: timestamppb.New(signal.Add(time.Minute)),
		EventCount: 12, Fields: map[string]string{"src_ip": entity},
		Origin: alertv1.Origin_ORIGIN_SCHEDULED_RULE, DetectedAt: timestamppb.New(signal.Add(2 * time.Minute)),
		RiskScore: 60, SignalId: signalID[:],
	}
	for _, e := range edit {
		e(a)
	}
	b, err := proto.Marshal(a)
	if err != nil {
		t.Fatalf("mã hoá Alert: %v", err)
	}
	return &kgo.Record{Key: []byte(slug), Value: b}
}

var window = time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)

// KT-09 qua cả đường: topic alert → PostgreSQL → GET /v1/alerts, kể cả khi đọc lại từ đầu như
// sau một lần sập giữa commit giao dịch và commit offset.
func TestService_AlertToAPI_KT09(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 2)
	const threeHits, replayed = "ip:45.9.1.2", "ip:45.9.1.3"
	foreign := alertRecord(t, "globex", threeHits, window, window) // khoá acme, thân globex: T-02
	foreign.Key = []byte("acme")
	recs := []*kgo.Record{
		alertRecord(t, "acme", threeHits, window, window),
		alertRecord(t, "acme", threeHits, window, window.Add(time.Minute)),
		{Key: []byte("acme"), Value: []byte("\xff\xff")}, // sai lược đồ, không chặn các bản sau
		foreign,
		// Qua được Decode nhưng PostgreSQL từ chối (SQLSTATE 22021): bỏ riêng nó, không kẹt.
		alertRecord(t, "acme", "ip:45.9.1.4", window, window, func(a *alertv1.Alert) { a.RuleName = "x\x00" }),
		alertRecord(t, "acme", threeHits, window, window.Add(2*time.Minute)),
		alertRecord(t, "acme", replayed, window, window),
		alertRecord(t, "acme", replayed, window, window),
		alertRecord(t, "acme", replayed, window, window),
		alertRecord(t, "globex", threeHits, window, window),
	}
	e.produce(t, recs...)

	tg := startTarget(t, e.cfg)
	eventually(t, "commit hết topic", func() bool { return e.committed(t, e.cfg.Group) == int64(len(recs)) })
	hits := func(tg *target, token string) map[string]int {
		status, alerts := tg.get(t, token, "")
		if status != http.StatusOK {
			t.Fatalf("GET /v1/alerts = %d", status)
		}
		out := map[string]int{}
		for _, a := range alerts {
			out[a.TenantID+" "+a.AlertID] += a.HitCount
			if a.RuleName != "SSH brute force ("+a.TenantID+")" {
				t.Errorf("cảnh báo của %s mang nội dung %q", a.TenantID, a.RuleName)
			}
		}
		return out
	}
	key := func(slug, entity string) string {
		id, err := ids.LegacyAlertID(tenanttest.New(t, slug), "ssh-bruteforce", 3, entity, window)
		if err != nil {
			t.Fatal(err)
		}
		return slug + " " + id
	}
	want := map[string]int{key("acme", threeHits): 3, key("acme", replayed): 1}
	if diff := cmp.Diff(want, hits(tg, acmeToken)); diff != "" {
		t.Errorf("hit_count qua API (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{
		"siem_alert_received_total": 10, "siem_alert_created_total": 3,
		"siem_alert_deduplicated_total": 2, "siem_alert_invalid_total": 3,
	}, tg.counters(t)); diff != "" {
		t.Errorf("metric (-muốn +nhận):\n%s", diff)
	}
	if s := tg.logs.String(); strings.Count(s, `"level":"ERROR"`) != 3 || strings.Contains(s, "45.9.1") || strings.Contains(s, acmeToken) {
		t.Errorf("log phải có 3 dòng ERROR cho 3 bản sai và không có nội dung hay token:\n%s", s)
	}

	// F-03: token sai thì 401; token acme không thấy globex dù globex có cảnh báo cùng thực thể.
	if status, alerts := tg.get(t, globexToken, ""); status != http.StatusUnauthorized || len(alerts) != 0 {
		t.Errorf("token lạ = %d, %d cảnh báo; muốn 401, 0", status, len(alerts))
	}
	if status, alerts := tg.get(t, acmeToken, "?tenant=globex"); status != http.StatusForbidden || len(alerts) != 0 {
		t.Errorf("token acme hỏi globex = %d, %d cảnh báo; muốn 403, 0", status, len(alerts))
	}
	// Metric mà dashboard vận hành cần: cảnh báo theo mức, lag, thời lượng API theo mã.
	if diff := cmp.Diff(map[string]float64{"info": 0, "low": 0, "medium": 0, "high": 3, "critical": 0},
		tg.samples(t, "siem_alert_created_total", "severity")); diff != "" {
		t.Errorf("siem_alert_created_total (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"0": 0, "1": 0}, tg.samples(t, "siem_kafka_consumer_lag_records", "partition")); diff != "" {
		t.Errorf("lag khi đã đọc hết (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"200": 1, "401": 1, "403": 1}, tg.samples(t, "siem_alert_api_request_seconds", "code")); diff != "" {
		t.Errorf("siem_alert_api_request_seconds (-muốn +nhận):\n%s", diff)
	}
	if err := tg.stop(t); err != nil {
		t.Fatalf("Run sau khi tắt êm = %v, muốn nil", err)
	}

	// Đọc lại toàn bộ topic bằng group mới, API của tenant globex: hit_count không đổi.
	again := e.cfg
	again.Group = testkit.Name(t, "alert-case")
	again.APIToken, again.APITenant = globexToken, "globex"
	tg2 := startTarget(t, again)
	eventually(t, "đọc lại hết topic", func() bool { return e.committed(t, again.Group) == int64(len(recs)) })
	if diff := cmp.Diff(map[string]int{key("globex", threeHits): 1}, hits(tg2, globexToken)); diff != "" {
		t.Errorf("hit_count của globex sau khi đọc lại (-muốn +nhận):\n%s", diff)
	}
	if c := tg2.counters(t); c["siem_alert_created_total"] != 0 || c["siem_alert_deduplicated_total"] != 7 {
		t.Errorf("metric khi đọc lại = %v; muốn 0 tạo mới, 7 trùng", c)
	}
	if err := tg2.stop(t); err != nil {
		t.Fatalf("Run lần hai = %v", err)
	}
	tg3 := startTarget(t, e.cfg)
	if diff := cmp.Diff(want, hits(tg3, acmeToken)); diff != "" {
		t.Errorf("hit_count của acme sau khi đọc lại (-muốn +nhận):\n%s", diff)
	}
}

// PostgreSQL mất rồi có lại: không commit, không mất cảnh báo, /readyz phản ánh đúng.
func TestService_PostgresOutage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	proxy := testkit.NewProxy(t, dsnHost(t, e.cfg.PostgresDSN))
	cfg := e.cfg
	cfg.PostgresDSN = withHost(t, cfg.PostgresDSN, proxy.Addr())
	tg := startTarget(t, cfg)

	proxy.Cut()
	e.produce(t, alertRecord(t, "acme", "ip:45.9.1.2", window, window))
	eventually(t, "/readyz 503 khi PostgreSQL chết", func() bool { return tg.readyz() == http.StatusServiceUnavailable })
	if status, _ := tg.get(t, acmeToken, ""); status != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/alerts khi PostgreSQL chết = %d, muốn 503", status)
	}
	if n := e.committed(t, cfg.Group); n > 0 {
		t.Errorf("đã commit %d bản ghi khi chưa ghi được kho", n)
	}

	proxy.Restore()
	eventually(t, "commit sau khi PostgreSQL trở lại", func() bool { return e.committed(t, cfg.Group) == 1 })
	if status, alerts := tg.get(t, acmeToken, ""); status != http.StatusOK || len(alerts) != 1 || alerts[0].HitCount != 1 {
		t.Errorf("GET sau sự cố = %d %+v; muốn 1 cảnh báo hit_count 1", status, alerts)
	}
	if tg.readyz() != http.StatusOK {
		t.Error("/readyz vẫn 503 sau khi hồi phục")
	}
	if s := tg.logs.String(); !strings.Contains(s, "alert store recovered") {
		t.Errorf("log thiếu dòng hồi phục:\n%s", s)
	}
}

// Tắt khi đang kẹt thử lại: thoát sạch trong hạn, bản ghi chưa ghi không bị commit.
func TestService_StopDuringOutage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	proxy := testkit.NewProxy(t, dsnHost(t, e.cfg.PostgresDSN))
	cfg := e.cfg
	cfg.PostgresDSN = withHost(t, cfg.PostgresDSN, proxy.Addr())
	tg := startTarget(t, cfg)
	proxy.Cut()
	e.produce(t, alertRecord(t, "acme", "ip:45.9.1.2", window, window))
	eventually(t, "/readyz 503", func() bool { return tg.readyz() == http.StatusServiceUnavailable })
	if err := tg.stop(t); err != nil {
		t.Errorf("Run khi tắt giữa sự cố = %v, muốn nil", err)
	}
	if n := e.committed(t, cfg.Group); n > 0 {
		t.Errorf("đã commit %d bản ghi chưa ghi kho", n)
	}
}

// Lỗi nhóm Bug (thiếu bảng) dừng target thay vì bỏ qua cảnh báo; phần đã ghi trước đó được commit.
func TestService_BugStopsWithoutSkipping(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	tg := startTarget(t, e.cfg)
	e.produce(t, alertRecord(t, "acme", "ip:45.9.1.2", window, window))
	eventually(t, "commit bản ghi đầu", func() bool { return e.committed(t, e.cfg.Group) == 1 })

	conn, err := pgx.Connect(t.Context(), e.admin.Reveal())
	if err != nil {
		t.Fatalf("kết nối quản trị: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	if _, err := conn.Exec(t.Context(), "DROP TABLE siem.alert_signals"); err != nil {
		t.Fatalf("xoá bảng: %v", err)
	}
	e.produce(t,
		&kgo.Record{Key: []byte("acme"), Value: []byte("\xff\xff")}, // xử lý xong (bỏ) trước bản lỗi
		alertRecord(t, "acme", "ip:45.9.1.3", window, window))
	if err := tg.wait(t); err == nil || !strings.Contains(err.Error(), "42P01") {
		t.Errorf("Run = %v, muốn lỗi thiếu bảng 42P01", err)
	}
	if n := e.committed(t, e.cfg.Group); n != 2 {
		t.Errorf("offset đã commit = %d, muốn 2: dừng ngay trước cảnh báo chưa ghi", n)
	}
}

// TestStartup_InstallID: danh tính trong cấu hình khớp database thì chạy; lệch mã, lệch kiểu cài
// hay database chưa được cài thì từ chối ngay lúc khởi động, lỗi nêu cả hai giá trị.
func TestStartup_InstallID(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	blank := testkit.MigratedPostgres(t) // đã migrate nhưng chưa ghi danh tính
	tests := []struct {
		name string
		edit func(*alertcase.Config)
		want []string // rỗng là khởi động được
	}{
		{name: "khớp", edit: func(*alertcase.Config) {}},
		{
			name: "mã khác", edit: func(c *alertcase.Config) { c.Install.ID = other },
			want: []string{other.String(), e.cfg.Install.ID.String()},
		},
		{
			name: "kiểu cài khác", edit: func(c *alertcase.Config) { c.Install.Profile = install.Cluster },
			want: []string{`"cluster"`, `"lab"`},
		},
		{
			name: "chưa cài", edit: func(c *alertcase.Config) {
				c.PostgresDSN = testkit.PostgresDSNAs(t, blank, "siem_app", testkit.PostgresServicePassword)
			},
			want: []string{"siemctl migrate up"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := e.cfg
			tt.edit(&cfg)
			svc, err := alertcase.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
			if err == nil {
				if err := svc.Close(t.Context()); err != nil {
					t.Errorf("Close: %v", err)
				}
			}
			if len(tt.want) == 0 {
				if err != nil {
					t.Errorf("New = %v, muốn khởi động được", err)
				}
				return
			}
			if err == nil {
				t.Fatal("New = nil, muốn từ chối")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("New = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}

// TestNew_FailsWithoutMigration: database chưa migrate thì hỏng lúc khởi động và nói phải chạy
// lệnh nào, không đợi tới cảnh báo đầu tiên.
func TestNew_FailsWithoutMigration(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	dsn, _ := testkit.PostgresDatabase(t)
	cfg := e.cfg
	cfg.PostgresDSN = dsn
	if _, err := alertcase.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry()); err == nil || !strings.Contains(err.Error(), "siemctl migrate up") {
		t.Errorf("New trên database trống = %v, muốn lỗi nhắc siemctl migrate up", err)
	}
}

func dsnHost(t *testing.T, dsn logging.Secret) string {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	return u.Host
}

func withHost(t *testing.T, dsn logging.Secret, host string) logging.Secret {
	t.Helper()
	u, err := url.Parse(dsn.Reveal())
	if err != nil {
		t.Fatalf("DSN không phải URL: %v", err)
	}
	u.Host = host
	return logging.Secret(u.String())
}

// Cảnh báo của bản cài khác trong topic: alert-case dừng với lỗi nêu toạ độ, không ghi và không
// commit gì của lô đó, dù khởi động lại nhiều lần. Khai accept_ids thì cả hai được ghi.
func TestService_InstallMismatchStops_INV01(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	e.produce(t,
		alertRecord(t, "acme", "ip:45.9.1.2", window, window),
		alertRecord(t, "acme", "ip:45.9.1.3", window, window, func(a *alertv1.Alert) { a.InstallId = other[:] }),
	)
	for i := range 3 {
		tg := startTarget(t, e.cfg)
		err := tg.wait(t)
		var mismatch *install.MismatchError
		if !errors.As(err, &mismatch) || mismatch.Got != other || !strings.Contains(err.Error(), "offset 1") {
			t.Fatalf("lần %d: Run = %v, muốn *MismatchError ở offset 1", i+1, err)
		}
	}
	if n := e.committed(t, e.cfg.Group); n != 0 {
		t.Errorf("offset đã commit = %d, muốn 0", n)
	}

	cfg := e.cfg
	cfg.Gate = install.NewGate(testkit.InstallID, []uuid.UUID{other}, nil)
	tg := startTarget(t, cfg)
	eventually(t, "commit hết topic", func() bool { return e.committed(t, cfg.Group) == 2 })
	status, alerts := tg.get(t, acmeToken, "")
	if status != http.StatusOK || len(alerts) != 2 {
		t.Errorf("GET /v1/alerts = %d, %d cảnh báo; muốn 200, 2", status, len(alerts))
	}
	for _, a := range alerts {
		if a.HitCount != 1 {
			t.Errorf("hit_count = %d, muốn 1: ba lần dừng không được ghi gì", a.HitCount)
		}
	}
}
