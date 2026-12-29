package normalize_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/retention"
)

// Seam: Normalizer.Process đứng trên normalize.NewSources, với một bảng nguồn giả ở dưới. Bài dùng
// synctest nên 10 giây chờ và 60 giây nhớ "lạ" chạy bằng đồng hồ giả (LLD 03 mục 3.5).

// fakeTable là bảng nguồn giả đứng thay bản chụp: nguồn nằm trong map, việc làm mới do bài điều khiển.
type fakeTable struct {
	// refresh chạy ở mỗi lần Refresh; nil là làm mới được mà không đổi gì.
	refresh func(ctx context.Context) error
	loaded  chan struct{}

	mu        sync.Mutex // bảo vệ hai trường dưới
	sources   map[string]normalize.Source
	refreshes int
}

// newFakeTable trả bảng đã nạp sẵn năm nguồn mà các bài trong gói dùng: hai lớp thời hạn (30 và 365
// ngày), một parser cho mỗi loại, và một nguồn khai parser chưa có.
func newFakeTable(t testing.TB) *fakeTable {
	t.Helper()
	saigon, err := time.LoadLocation("Asia/Ho_Chi_Minh")
	if err != nil {
		t.Fatalf("nạp múi giờ: %v", err)
	}
	short := retention.Policy{StorageClass: 0, RetentionDays: 30}
	long := retention.Policy{StorageClass: 2, RetentionDays: 365}
	f := &fakeTable{loaded: make(chan struct{}), sources: map[string]normalize.Source{
		"web01":     {Parser: "sshd", Location: saigon, Policy: short},
		"plain":     {Parser: "syslog5424", Location: time.UTC, Policy: short},
		"legacy":    {Parser: "syslog3164", Location: time.UTC, Policy: short},
		"nop":       {Parser: "auto", Location: time.UTC, Policy: short},
		"dc01":      {Parser: "sshd", Location: time.UTC, Policy: long},
		"khong-che": {Parser: "sshd", Location: time.UTC, Policy: short, NoMask: true},
	}}
	close(f.loaded)
	return f
}

// Find thực hiện normalize.Table.
func (f *fakeTable) Find(sourceID string) (normalize.Source, bool) {
	select {
	case <-f.loaded:
	default:
		return normalize.Source{}, false // như bản chụp thật: chưa có bản thì chưa biết nguồn nào
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sources[sourceID]
	return s, ok
}

// Fallback thực hiện normalize.Table: lớp 0 của bảng giả giữ 90 ngày, khác 30 ngày của các nguồn để
// bài thấy được lớp nào đã dùng.
func (f *fakeTable) Fallback() retention.Policy {
	return retention.Policy{StorageClass: 0, RetentionDays: 90}
}

// Refresh thực hiện normalize.Table: đếm lần gọi rồi chạy hàm của bài.
func (f *fakeTable) Refresh(ctx context.Context) error {
	f.mu.Lock()
	f.refreshes++
	f.mu.Unlock()
	if f.refresh == nil {
		return nil
	}
	return f.refresh(ctx)
}

// Loaded thực hiện normalize.Table.
func (f *fakeTable) Loaded() <-chan struct{} { return f.loaded }

// add thêm một nguồn sshd, như siemctl vừa tạo nó và bản chụp vừa đọc lại.
func (f *fakeTable) add(sourceID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sources[sourceID] = normalize.Source{Parser: "sshd", Location: time.UTC, Policy: retention.Policy{StorageClass: 2, RetentionDays: 365}}
}

// calls trả số lần Refresh đã được gọi.
func (f *fakeTable) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.refreshes
}

// loginLine là một dòng sshd đăng nhập hỏng, đúng định dạng nguồn parser "sshd" đọc được.
const loginLine = "<86>1 2026-11-25T02:15:15Z web-09 sshd 1 - - Failed password for root from 45.9.1.2 port 1 ssh2"

// counterValue đọc giá trị một counter không nhãn từ registry của bài; 0 khi không có.
func counterValue(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("đọc metric: %v", err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	return 0
}

// timed chạy Process và trả cả thời gian nó mất theo đồng hồ của synctest.
func timed(t *testing.T, n *normalize.Normalizer, sourceID string, idx uint64) (normalize.Result, time.Duration) {
	t.Helper()
	start := time.Now()
	res := process(t, n, record(t, envelope(t, sourceID, idx, []byte(loginLine))))
	return res, time.Since(start)
}

// PostgreSQL chết: nguồn lạ làm normalizer chờ 10 giây đúng một lần mỗi phút cho mỗi nguồn, rồi thành
// Base Event unknown_source còn đủ dòng gốc, chứ không mất (INV-04). Hai kiểu chết: từ chối ngay, và
// treo tới hết hạn.
func TestNormalize_UnknownSource_INV04(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		refresh func(ctx context.Context) error
	}{
		{name: "PostgreSQL từ chối ngay", refresh: func(context.Context) error { return errors.New("connection refused") }},
		{name: "PostgreSQL treo", refresh: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				table := newFakeTable(t)
				table.refresh = tt.refresh
				reg := prometheus.NewRegistry()
				m, err := normalize.NewMetrics(reg)
				if err != nil {
					t.Fatalf("NewMetrics: %v", err)
				}
				n := normalize.NewNormalizer(normalize.NewSources(table), testkit.InstallGate(), normalize.WithMetrics(m))

				res, waited := timed(t, n, "web-09", 0)
				if waited != 10*time.Second {
					t.Errorf("nguồn lạ lần đầu chờ %s, muốn 10 s", waited)
				}
				ev := res.Event
				if ev == nil {
					t.Fatalf("Process = DLQ %v, muốn Base Event", res.DeadLetter)
				}
				if ev.GetClassUid() != 0 || ev.GetParseError() != "unknown_source" || ev.GetParser() != "" {
					t.Errorf("class_uid, parse_error, parser = %d, %q, %q; muốn 0, unknown_source, rỗng",
						ev.GetClassUid(), ev.GetParseError(), ev.GetParser())
				}
				// received_at 2026-11-25, giữ 90 ngày cộng một ngày.
				if got := ev.GetExpiresAt().AsTime().Format(time.RFC3339); ev.GetStorageClass() != 0 || got != "2027-02-24T00:00:00Z" {
					t.Errorf("storage_class, expires_at = %d, %s; muốn 0, 2027-02-24", ev.GetStorageClass(), got)
				}
				if string(ev.GetRawData()) != loginLine || ev.GetSourceId() != "web-09" {
					t.Errorf("raw_data, source_id = %q, %q; muốn dòng gốc của web-09", ev.GetRawData(), ev.GetSourceId())
				}

				before := table.calls()
				if res, waited := timed(t, n, "web-09", 1); waited != 0 || res.Event.GetParseError() != "unknown_source" || table.calls() != before {
					t.Errorf("bản ghi kế tiếp của cùng nguồn: chờ %s, parse_error %q, làm mới thêm %d lần; muốn đi ngay",
						waited, res.Event.GetParseError(), table.calls()-before)
				}
				if _, waited := timed(t, n, "db-09", 2); waited != 10*time.Second {
					t.Errorf("nguồn lạ khác chờ %s, muốn 10 s riêng của nó", waited)
				}
				time.Sleep(time.Minute)
				if _, waited := timed(t, n, "web-09", 3); waited != 10*time.Second {
					t.Errorf("sau một phút nguồn lạ chờ %s, muốn hỏi lại 10 s", waited)
				}

				if got := counterValue(t, reg, "siem_normalizer_unknown_source_total"); got != 4 {
					t.Errorf("siem_normalizer_unknown_source_total = %v, muốn 4", got)
				}
			})
		})
	}
}

// Nguồn vừa tạo mà bản chụp chưa có: normalizer chờ bản chụp mới rồi parse như thường. Làm mới được
// mà vẫn không có nguồn thì kết luận ngay, không chờ cho đủ 10 giây.
func TestNormalize_NewSourceWaitsForSnapshot(t *testing.T) {
	t.Parallel()
	down := errors.New("connection refused")
	for _, tt := range []struct {
		name      string
		appearsAt int // lần Refresh thứ mấy thì bảng có nguồn; 0 là không bao giờ
		fails     int // bấy nhiêu lần Refresh đầu hỏng
		wantClass uint32
		wantError string
		wantWait  time.Duration
		wantCalls int
	}{
		{name: "có ngay ở lượt đọc đầu", appearsAt: 1, wantClass: 3002, wantCalls: 1},
		{name: "PostgreSQL trục trặc hai lần rồi đọc được", appearsAt: 3, fails: 2, wantClass: 3002, wantWait: 2 * time.Second, wantCalls: 3},
		{name: "đọc được mà không có nguồn", wantError: "unknown_source", wantCalls: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				table := newFakeTable(t)
				calls := 0
				table.refresh = func(context.Context) error {
					calls++
					if calls == tt.appearsAt {
						table.add("web-09")
					}
					if calls <= tt.fails {
						return down
					}
					return nil
				}
				n := normalize.NewNormalizer(normalize.NewSources(table), testkit.InstallGate())
				res, waited := timed(t, n, "web-09", 0)
				if res.Event == nil {
					t.Fatalf("Process = DLQ %v, muốn sự kiện", res.DeadLetter)
				}
				if res.Event.GetClassUid() != tt.wantClass || res.Event.GetParseError() != tt.wantError {
					t.Errorf("class_uid, parse_error = %d, %q; muốn %d, %q",
						res.Event.GetClassUid(), res.Event.GetParseError(), tt.wantClass, tt.wantError)
				}
				if waited != tt.wantWait || table.calls() != tt.wantCalls {
					t.Errorf("chờ %s sau %d lần làm mới, muốn %s sau %d lần", waited, table.calls(), tt.wantWait, tt.wantCalls)
				}
			})
		})
	}
}

// Tắt tiến trình giữa lúc chờ: Process trả lỗi chứ không ra Base Event, để lô không được commit và
// được đọc lại. Lần sau nguồn đó vẫn được chờ, vì chưa ai kết luận nó là lạ.
func TestNormalize_ShutdownWhileWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		table := newFakeTable(t)
		table.refresh = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		n := normalize.NewNormalizer(normalize.NewSources(table), testkit.InstallGate())
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(3*time.Second, cancel)

		start := time.Now()
		res, err := n.Process(ctx, record(t, envelope(t, "web-09", 0, []byte(loginLine))))
		if !errors.Is(err, context.Canceled) || res.Event != nil || res.DeadLetter != nil || time.Since(start) != 3*time.Second {
			t.Fatalf("Process = %v, %v sau %s; muốn chỉ lỗi context.Canceled sau 3 s", res, err, time.Since(start))
		}
		if _, waited := timed(t, n, "web-09", 0); waited != 10*time.Second {
			t.Errorf("sau lần bị cắt, nguồn chờ %s, muốn 10 s", waited)
		}
	})
}
