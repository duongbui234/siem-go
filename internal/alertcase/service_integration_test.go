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
)

// Seam: target alert-case trên Kafka và PostgreSQL thật của lab: vào là topic
// alert, ra là GET /v1/alerts và offset đã commit. Test produce Alert đúng như Emitter sẽ làm.

const (
	apiToken   = "integration-only-api-token-0123456789"
	wrongToken = "integration-only-wrong-token-012345678"
	waitLimit  = 30 * time.Second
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
	// /readyz 200 có trước khi kho được kiểm; chờ postgres "up" thì REST mới trả dữ liệu.
	eventually(t, "target sẵn sàng, kho đã kiểm", func() bool { return tg.postgres() == "up" })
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

// postgres trả trạng thái postgres trong thân /readyz; rỗng khi /readyz không phải 200 hay chưa
// dùng PostgreSQL lần nào. Đòi 200: PostgreSQL chết không được làm target thôi sẵn sàng.
func (tg *target) postgres() string { return postgresState(tg.ready) }

// postgresState đọc trạng thái postgres từ /readyz mà ready phục vụ.
func postgresState(ready http.Handler) string {
	w := httptest.NewRecorder()
	ready.ServeHTTP(w, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/readyz", nil))
	var body struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil {
		return ""
	}
	return body.Dependencies["postgres"]
}

type alertView struct {
	AlertID  string `json:"alert_id"`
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
			APIToken:    apiToken,
			Topic:       testkit.Topic(t, partitions), Group: testkit.Name(t, "alert-case"),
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
	offsets := testkit.FetchOffsets(t, e.adm, group)
	var n int64
	offsets.Each(func(o kadm.OffsetResponse) {
		if o.Topic == e.cfg.Topic {
			n += o.At
		}
	})
	return n
}

// alertIDFor là mã cảnh báo của thực thể entity trong cửa sổ bắt đầu lúc window.
func alertIDFor(entity string, window time.Time) string {
	return ids.NewAlertID(testkit.InstallID, "ssh-bruteforce", []ids.EntityField{{Name: "entity", Value: entity}}, window).String()
}

// alertRecord dựng bản ghi như bên phát cảnh báo sẽ làm: khoá là mã cảnh báo, mã tính bằng gói
// ids. signal phân biệt các lần phát: cùng signal là cùng một lần phát.
func alertRecord(t *testing.T, entity string, window, signal time.Time, edit ...func(*alertv1.Alert)) *kgo.Record {
	t.Helper()
	signalID := ids.ScheduledSignalID(testkit.InstallID, "ssh-bruteforce", []ids.EntityField{{Name: "entity", Value: entity}}, signal)
	a := &alertv1.Alert{
		SchemaVersion: 1, AlertId: alertIDFor(entity, window), InstallId: testkit.InstallID[:],
		RuleId: "ssh-bruteforce", RuleVersion: 3, RuleName: "SSH brute force",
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
	return &kgo.Record{Key: []byte(a.GetAlertId()), Value: b}
}

var window = time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)

// KT-09, INV-05 qua cả đường: topic alert → PostgreSQL → GET /v1/alerts, kể cả khi đọc lại từ đầu
// như sau một lần sập giữa commit giao dịch và commit offset.
func TestService_AlertToAPI_KT09(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 2)
	const threeHits, replayed, other = "ip:45.9.1.2", "ip:45.9.1.3", "ip:45.9.1.5"
	misKeyed := alertRecord(t, threeHits, window, window.Add(time.Hour))
	misKeyed.Key = []byte(alertIDFor(other, window)) // khoá của cảnh báo khác: sai partition
	recs := []*kgo.Record{
		alertRecord(t, threeHits, window, window),
		alertRecord(t, threeHits, window, window.Add(time.Minute)),
		{Key: []byte("junk"), Value: []byte("\xff\xff")}, // sai lược đồ, không chặn các bản sau
		misKeyed,
		// Qua được Decode nhưng PostgreSQL từ chối (SQLSTATE 22021): bỏ riêng nó, không kẹt.
		alertRecord(t, "ip:45.9.1.4", window, window, func(a *alertv1.Alert) { a.RuleName = "x\x00" }),
		alertRecord(t, threeHits, window, window.Add(2*time.Minute)),
		alertRecord(t, replayed, window, window),
		alertRecord(t, replayed, window, window),
		alertRecord(t, replayed, window, window),
		alertRecord(t, other, window, window),
	}
	e.produce(t, recs...)

	tg := startTarget(t, e.cfg)
	eventually(t, "commit hết topic", func() bool { return e.committed(t, e.cfg.Group) == int64(len(recs)) })
	hits := func(tg *target) map[string]int {
		status, alerts := tg.get(t, apiToken, "")
		if status != http.StatusOK {
			t.Fatalf("GET /v1/alerts = %d", status)
		}
		out := map[string]int{}
		for _, a := range alerts {
			out[a.AlertID] += a.HitCount
			if a.RuleName != "SSH brute force" {
				t.Errorf("cảnh báo %s mang nội dung %q", a.AlertID, a.RuleName)
			}
		}
		return out
	}
	want := map[string]int{alertIDFor(threeHits, window): 3, alertIDFor(replayed, window): 1, alertIDFor(other, window): 1}
	if diff := cmp.Diff(want, hits(tg)); diff != "" {
		t.Errorf("hit_count qua API (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{
		"siem_alert_received_total": 10, "siem_alert_created_total": 3,
		"siem_alert_deduplicated_total": 2, "siem_alert_invalid_total": 3,
	}, tg.counters(t)); diff != "" {
		t.Errorf("metric (-muốn +nhận):\n%s", diff)
	}
	if s := tg.logs.String(); strings.Count(s, `"level":"ERROR"`) != 3 || strings.Contains(s, "45.9.1") || strings.Contains(s, apiToken) {
		t.Errorf("log phải có 3 dòng ERROR cho 3 bản sai và không có nội dung hay token:\n%s", s)
	}

	// T-25: token sai thì 401.
	if status, alerts := tg.get(t, wrongToken, ""); status != http.StatusUnauthorized || len(alerts) != 0 {
		t.Errorf("token lạ = %d, %d cảnh báo; muốn 401, 0", status, len(alerts))
	}
	// Metric mà dashboard vận hành cần: cảnh báo theo mức, lag, thời lượng API theo mã.
	if diff := cmp.Diff(map[string]float64{"info": 0, "low": 0, "medium": 0, "high": 3, "critical": 0},
		tg.samples(t, "siem_alert_created_total", "severity")); diff != "" {
		t.Errorf("siem_alert_created_total (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"0": 0, "1": 0}, tg.samples(t, "siem_kafka_consumer_lag_records", "partition")); diff != "" {
		t.Errorf("lag khi đã đọc hết (-muốn +nhận):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]float64{"200": 1, "401": 1}, tg.samples(t, "siem_alert_api_request_seconds", "code")); diff != "" {
		t.Errorf("siem_alert_api_request_seconds (-muốn +nhận):\n%s", diff)
	}
	if err := tg.stop(t); err != nil {
		t.Fatalf("Run sau khi tắt êm = %v, muốn nil", err)
	}

	// Đọc lại toàn bộ topic bằng group mới: không lần phát nào được đếm thêm.
	again := e.cfg
	again.Group = testkit.Name(t, "alert-case")
	tg2 := startTarget(t, again)
	eventually(t, "đọc lại hết topic", func() bool { return e.committed(t, again.Group) == int64(len(recs)) })
	if diff := cmp.Diff(want, hits(tg2)); diff != "" {
		t.Errorf("hit_count sau khi đọc lại (-muốn +nhận):\n%s", diff)
	}
	if c := tg2.counters(t); c["siem_alert_created_total"] != 0 || c["siem_alert_deduplicated_total"] != 7 {
		t.Errorf("metric khi đọc lại = %v; muốn 0 tạo mới, 7 trùng", c)
	}
	if err := tg2.stop(t); err != nil {
		t.Fatalf("Run lần hai = %v", err)
	}
}

// PostgreSQL mất rồi có lại: không commit, không mất cảnh báo, /readyz vẫn 200 và thân nói đúng.
func TestService_PostgresOutage(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	proxy := testkit.NewProxy(t, dsnHost(t, e.cfg.PostgresDSN))
	cfg := e.cfg
	cfg.PostgresDSN = withHost(t, cfg.PostgresDSN, proxy.Addr())
	tg := startTarget(t, cfg)

	proxy.Cut()
	e.produce(t, alertRecord(t, "ip:45.9.1.2", window, window))
	eventually(t, "/readyz 200, postgres down", func() bool { return tg.postgres() == "down" })
	if status, _ := tg.get(t, apiToken, ""); status != http.StatusServiceUnavailable {
		t.Errorf("GET /v1/alerts khi PostgreSQL chết = %d, muốn 503", status)
	}
	if n := e.committed(t, cfg.Group); n > 0 {
		t.Errorf("đã commit %d bản ghi khi chưa ghi được kho", n)
	}

	proxy.Restore()
	eventually(t, "commit sau khi PostgreSQL trở lại", func() bool { return e.committed(t, cfg.Group) == 1 })
	if status, alerts := tg.get(t, apiToken, ""); status != http.StatusOK || len(alerts) != 1 || alerts[0].HitCount != 1 {
		t.Errorf("GET sau sự cố = %d %+v; muốn 1 cảnh báo hit_count 1", status, alerts)
	}
	if got := tg.postgres(); got != "up" {
		t.Errorf("postgres trong /readyz sau hồi phục = %q, muốn up", got)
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
	e.produce(t, alertRecord(t, "ip:45.9.1.2", window, window))
	eventually(t, "/readyz 200, postgres down", func() bool { return tg.postgres() == "down" })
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
	e.produce(t, alertRecord(t, "ip:45.9.1.2", window, window))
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
		&kgo.Record{Key: []byte("junk"), Value: []byte("\xff\xff")}, // xử lý xong (bỏ) trước bản lỗi
		alertRecord(t, "ip:45.9.1.3", window, window))
	if err := tg.wait(t); err == nil || !strings.Contains(err.Error(), "42P01") {
		t.Errorf("Run = %v, muốn lỗi thiếu bảng 42P01", err)
	}
	if n := e.committed(t, e.cfg.Group); n != 2 {
		t.Errorf("offset đã commit = %d, muốn 2: dừng ngay trước cảnh báo chưa ghi", n)
	}
}

// TestStartup_InstallID: danh tính trong cấu hình khớp database thì chạy; lệch mã, lệch kiểu cài
// hay database chưa được cài thì Run trả lỗi ngay sau khi PostgreSQL trả lời, trước khi ghi hay
// phục vụ gì, lỗi nêu cả hai giá trị.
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
			err := runUntilChecked(t, cfg)
			if len(tt.want) == 0 {
				if err != nil {
					t.Errorf("Run = %v, muốn khởi động được", err)
				}
				return
			}
			if err == nil {
				t.Fatal("kho được chấp nhận, muốn Run trả lỗi")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Run = %q, muốn nêu %s", err, w)
				}
			}
		})
	}
}

// TestRun_FailsWithoutMigration: database chưa migrate thì hỏng lúc khởi động và nói phải chạy
// lệnh nào, không đợi tới cảnh báo đầu tiên.
func TestRun_FailsWithoutMigration(t *testing.T) {
	t.Parallel()
	e := newEnv(t, 1)
	dsn, _ := testkit.PostgresDatabase(t)
	cfg := e.cfg
	cfg.PostgresDSN = dsn
	if err := runUntilChecked(t, cfg); err == nil || !strings.Contains(err.Error(), "siemctl migrate up") {
		t.Errorf("Run trên database trống = %v, muốn lỗi nhắc siemctl migrate up", err)
	}
}

// runUntilChecked chạy target tới khi nó quyết xong về kho: trả lỗi của Run khi kho bị từ chối, hay
// tắt target và trả lỗi lúc tắt khi kho được chấp nhận. New hỏng thì bài hỏng.
func runUntilChecked(t *testing.T, cfg alertcase.Config) error {
	t.Helper()
	svc, err := alertcase.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("alertcase.New: %v", err)
	}
	defer func() {
		if err := svc.Close(context.Background()); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	checker := health.NewChecker(nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	probe := checker.Probe("alert-case")
	go func() { done <- svc.Run(ctx, probe) }()
	deadline := time.After(waitLimit)
	for {
		select {
		case err := <-done:
			return err
		case <-deadline:
			t.Fatalf("sau %s chưa quyết về kho", waitLimit)
		case <-time.After(50 * time.Millisecond):
			if postgresState(checker.Handler()) == "up" {
				cancel()
				return <-done
			}
		}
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
		alertRecord(t, "ip:45.9.1.2", window, window),
		alertRecord(t, "ip:45.9.1.3", window, window, func(a *alertv1.Alert) { a.InstallId = other[:] }),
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
	status, alerts := tg.get(t, apiToken, "")
	if status != http.StatusOK || len(alerts) != 2 {
		t.Errorf("GET /v1/alerts = %d, %d cảnh báo; muốn 200, 2", status, len(alerts))
	}
	for _, a := range alerts {
		if a.HitCount != 1 {
			t.Errorf("hit_count = %d, muốn 1: ba lần dừng không được ghi gì", a.HitCount)
		}
	}
}
