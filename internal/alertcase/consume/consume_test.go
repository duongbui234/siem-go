package consume_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/duongbui234/siem-go/internal/alertcase/consume"
	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// topic giả topic alert: mỗi lần Poll giao một lô, hết lô thì chờ tới khi tắt.
type topic struct {
	batches [][]*kgo.Record

	// mu bảo vệ các trường dưới.
	mu        sync.Mutex
	committed []int64 // offset của các bản ghi đã commit
}

func (s *topic) Poll(ctx context.Context) ([]*kgo.Record, error) {
	if len(s.batches) == 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	b := s.batches[0]
	s.batches = s.batches[1:]
	return b, nil
}

func (s *topic) Commit(_ context.Context, recs ...*kgo.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range recs {
		s.committed = append(s.committed, r.Offset)
	}
	return nil
}

func (s *topic) offsets() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.committed)
}

func (*topic) AllowRebalance() {}

// recorder giả kho bằng một hàm trả kết quả của từng lần ghi.
type recorder func() error

func (r recorder) Record(context.Context, store.Alert, ids.SignalID) (store.Outcome, error) {
	if err := r(); err != nil {
		return 0, err
	}
	return store.Created, nil
}

func record(t *testing.T, offset int64) *kgo.Record {
	t.Helper()
	return &kgo.Record{Topic: "alert", Offset: offset, Key: []byte(alertID), Value: encode(t, sampleAlert())}
}

// logLine là phần của một dòng log mà test xét.
type logLine struct {
	Level    string        `json:"level"`
	Msg      string        `json:"msg"`
	Count    int           `json:"count"`
	Duration time.Duration `json:"duration"`
}

func parseLogs(t *testing.T, b []byte) []logLine {
	t.Helper()
	var out []logLine
	for l := range bytes.Lines(b) {
		var v logLine
		if err := json.Unmarshal(l, &v); err != nil {
			t.Fatalf("dòng log %q: %v", l, err)
		}
		out = append(out, v)
	}
	return out
}

type fixture struct {
	topic *topic
	logs  bytes.Buffer
	ready http.Handler
	stop  func() error // tắt và trả kết quả của Run
}

// start chạy Loop trong bubble của synctest. Chỉ đọc logs sau stop.
func start(t *testing.T, store recorder, batches ...[]*kgo.Record) *fixture {
	t.Helper()
	f := &fixture{topic: &topic{batches: batches}}
	m, err := consume.NewMetrics(prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	checker := health.NewChecker(nil)
	p := checker.Probe("alert-case")
	p.SetReady(true)
	f.ready = checker.Handler()
	l := consume.NewLoop(f.topic, store, testkit.InstallGate(), m, slog.New(slog.NewJSONHandler(&f.logs, nil)))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx, p) }()
	f.stop = func() error {
		cancel()
		return <-done
	}
	return f
}

// readyz trả mã của /readyz và trạng thái postgres trong thân.
func (f *fixture) readyz(t *testing.T) (code int, postgres string) {
	t.Helper()
	w := httptest.NewRecorder()
	f.ready.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", nil))
	var body struct {
		Dependencies map[string]string `json:"dependencies"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("thân /readyz %q: %v", w.Body, err)
	}
	return w.Code, body.Dependencies["postgres"]
}

var errRefused = &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}

// PostgreSQL chết 7 phút: WARN mỗi lần thử, ERROR đúng một lần khi quá 5 phút, INFO khi hồi phục;
// trong lúc đó không commit, /readyz vẫn 200 với postgres "down" (LLD 02 mục 3.12).
//
// Các mốc suy từ backoff 100 ms gấp đôi tới 10 s: lần thử thứ 8 ở 12,7 s, rồi cứ 10 s một lần.
func TestRun_LongOutageLogsErrorOnce(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		backAt := time.Now().Add(7 * time.Minute)
		f := start(t, func() error {
			if time.Now().Before(backAt) {
				return errRefused
			}
			return nil
		}, []*kgo.Record{record(t, 41)})

		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if got := f.topic.offsets(); len(got) != 0 {
			t.Errorf("đã commit %v khi kho chưa ghi được", got)
		}
		if code, pg := f.readyz(t); code != http.StatusOK || pg != "down" {
			t.Errorf("/readyz trong sự cố = %d, postgres %q; muốn 200, down", code, pg)
		}

		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if diff := cmp.Diff([]int64{41}, f.topic.offsets()); diff != "" {
			t.Errorf("offset đã commit (-muốn +nhận):\n%s", diff)
		}
		if code, pg := f.readyz(t); code != http.StatusOK || pg != "up" {
			t.Errorf("/readyz sau hồi phục = %d, postgres %q; muốn 200, up", code, pg)
		}
		if err := f.stop(); err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}

		warns := 0
		var rest []logLine
		for _, l := range parseLogs(t, f.logs.Bytes()) {
			if l.Level == "WARN" {
				warns++
				continue
			}
			rest = append(rest, l)
		}
		if warns != 47 { // 48 lần lỗi, một lần là ERROR
			t.Errorf("số dòng WARN = %d, muốn 47", warns)
		}
		want := []logLine{
			{Level: "ERROR", Msg: "alert store unavailable for too long", Count: 37, Duration: 302*time.Second + 700*time.Millisecond},
			{Level: "INFO", Msg: "alert store recovered", Count: 48, Duration: 422*time.Second + 700*time.Millisecond},
		}
		if diff := cmp.Diff(want, rest); diff != "" {
			t.Errorf("log ngoài WARN (-muốn +nhận):\n%s", diff)
		}
	})
}

// Một lần PostgreSQL khởi động lại mất một phút không được sinh dòng ERROR nào.
func TestRun_ShortOutageHasNoError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		backAt := time.Now().Add(time.Minute)
		f := start(t, func() error {
			if time.Now().Before(backAt) {
				return &pgconn.PgError{Code: "57P03"}
			}
			return nil
		}, []*kgo.Record{record(t, 1)})
		time.Sleep(10 * time.Minute)
		if err := f.stop(); err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}
		logs := parseLogs(t, f.logs.Bytes())
		for _, l := range logs {
			if l.Level == "ERROR" {
				t.Errorf("sự cố 1 phút sinh ERROR: %+v", l)
			}
		}
		if len(logs) == 0 || logs[len(logs)-1].Msg != "alert store recovered" {
			t.Errorf("dòng log cuối = %+v, muốn alert store recovered", logs)
		}
	})
}

// Sự cố kéo qua nhiều bản ghi: PostgreSQL chập chờn rồi từ chối giá trị của bản ghi 1 (bỏ qua), bản
// ghi 2 ghi được. Lần ghi được đó phải đóng sự cố, nếu không /readyz kẹt "down" dù kho đã bình thường.
func TestRun_OutageEndsAtNextStoredRecord(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		results := []error{errRefused, &pgconn.PgError{Code: "22003"}, nil}
		f := start(t, func() error {
			err := results[0]
			results = results[1:]
			return err
		}, []*kgo.Record{record(t, 1), record(t, 2)})
		time.Sleep(time.Minute)
		synctest.Wait()
		if _, pg := f.readyz(t); pg != "up" {
			t.Errorf("postgres trong /readyz sau khi ghi được = %q, muốn up", pg)
		}
		if diff := cmp.Diff([]int64{1, 2}, f.topic.offsets()); diff != "" {
			t.Errorf("offset đã commit (-muốn +nhận):\n%s", diff)
		}
		if err := f.stop(); err != nil {
			t.Errorf("Run = %v, muốn nil", err)
		}
	})
}

// Lỗi nhóm Bug: commit phần đã ghi trước nó, dừng với đúng lỗi đó, không thử lại và không bỏ qua.
func TestRun_BugStopsAtRecord(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		undefined := &pgconn.PgError{Code: "42P01"}
		results := []error{nil, undefined}
		f := start(t, func() error {
			err := results[0]
			results = results[1:]
			return err
		}, []*kgo.Record{record(t, 7), record(t, 8), record(t, 9)})
		synctest.Wait()
		if err := f.stop(); !errors.Is(err, undefined) {
			t.Errorf("Run = %v, muốn %v", err, undefined)
		}
		if diff := cmp.Diff([]int64{7}, f.topic.offsets()); diff != "" {
			t.Errorf("offset đã commit (-muốn +nhận):\n%s", diff)
		}
	})
}

// Cảnh báo của bản cài khác nằm sau một cảnh báo tốt trong cùng lô: Run dừng với lỗi nêu toạ độ,
// không ghi cảnh báo nào và không commit offset nào. Ghi phần đầu lô rồi mới dừng là mỗi lần khởi
// động lại lại ghi phần đó thêm một lần.
func TestRun_ForeignInstallStopsBeforeWriting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		other := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
		a := sampleAlert()
		a.InstallId = other[:]
		foreign := &kgo.Record{Topic: "alert", Offset: 6, Key: []byte("acme"), Value: encode(t, a)}
		writes := 0
		f := start(t, func() error {
			writes++
			return nil
		}, []*kgo.Record{record(t, 5), foreign})
		synctest.Wait()
		err := f.stop()
		var mismatch *install.MismatchError
		if !errors.As(err, &mismatch) || !strings.Contains(err.Error(), "offset 6") {
			t.Errorf("Run = %v, muốn *MismatchError nêu offset 6", err)
		}
		if writes != 0 || len(f.topic.offsets()) != 0 {
			t.Errorf("đã ghi %d cảnh báo, commit %v; muốn không gì", writes, f.topic.offsets())
		}
	})
}
