package normalize_test

import (
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Normalizer.Process với một bảng parser người dùng giả ở dưới, đổi được giữa lúc đang chạy như bản chụp thật
// (LLD 11 mục 3.4).

// fakeParsers là bảng parser giả: giữ con trỏ tới danh sách tệp, đổi nó nguyên khối như snapshot.Holder làm.
type fakeParsers struct {
	files  atomic.Pointer[[]parsers.File]
	loaded chan struct{}
}

// newFakeParsers trả bảng đã nạp sẵn files.
func newFakeParsers(files ...parsers.File) *fakeParsers {
	f := &fakeParsers{loaded: make(chan struct{})}
	f.set(files...)
	close(f.loaded)
	return f
}

// Files thực hiện normalize.UserParsers.
func (f *fakeParsers) Files() *[]parsers.File { return f.files.Load() }

// Loaded thực hiện normalize.UserParsers.
func (f *fakeParsers) Loaded() <-chan struct{} { return f.loaded }

// set thay cả bảng, như một lần đọc lại từ PostgreSQL.
func (f *fakeParsers) set(files ...parsers.File) { f.files.Store(&files) }

// appLogin trả tệp parser "app-login" mang phiên bản version: một dòng "LOGIN FAIL user=x" thành Authentication hỏng.
func appLogin(version string) parsers.File {
	return parsers.File{Name: "app-login", Source: fmt.Sprintf(`id: app-login
version: %s
author: test
license: MIT
read: [syslog]
cases:
  - name: hong
    when: {field: msg, regex: '^LOGIN FAIL user=(?P<user>\S+)$'}
    class: 3002
    activity: 1
    set:
      status_id: {const: 2}
      user.name: {from: user}
`, version)}
}

// appNormalizer dựng normalizer có nguồn "app01" khai parser app-login, cùng bảng parser table và registry của bài.
func appNormalizer(t *testing.T, table *fakeParsers) (*normalize.Normalizer, *prometheus.Registry) {
	t.Helper()
	sources := newFakeTable(t)
	sources.sources["app01"] = normalize.Source{Parser: "app-login", Location: time.UTC}
	reg := prometheus.NewRegistry()
	m, err := normalize.NewMetrics(reg)
	if err != nil {
		t.Fatalf("NewMetrics: %v", err)
	}
	n := normalize.NewNormalizer(normalize.NewSources(sources), testkit.InstallGate(),
		normalize.WithMetrics(m), normalize.WithUserParsers(table))
	return n, reg
}

// appLine là bản ghi thứ i của nguồn app01: một dòng mà app-login đọc được, tên người dùng mang số thứ tự.
func appLine(t testing.TB, i uint64) normalize.Record {
	t.Helper()
	line := "<86>1 2026-11-25T02:15:15Z web-09 app 1 - - LOGIN FAIL user=u" + strconv.FormatUint(i, 10)
	return record(t, envelope(t, "app01", i, []byte(line)))
}

// TestDecl_SwapUnderLoad_INV11 khoá rằng đổi parser giữa lúc đang chuẩn hoá không làm mất hay hỏng dòng nào: 200 lần đổi
// qua lại giữa hai phiên bản trong khi bốn goroutine xử lý liên tục, mỗi bản ghi vẫn thành đúng một sự kiện đọc được,
// bằng một trong hai phiên bản. Chạy với -race nên cũng là bài kiểm tra việc đổi tập parser.
func TestDecl_SwapUnderLoad_INV11(t *testing.T) {
	t.Parallel()
	const swaps, workers = 200, 4
	table := newFakeParsers(appLogin("1.0.0"))
	n, _ := appNormalizer(t, table)

	var processed, next atomic.Uint64
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				i := next.Add(1)
				res, err := n.Process(t.Context(), appLine(t, i))
				if err != nil || res.Event == nil {
					t.Errorf("dòng %d: Process = %v, %v; muốn sự kiện", i, res.DeadLetter, err)
					return
				}
				ev := res.Event
				version := ev.GetParserVersion()
				if ev.GetParser() != "app-login" || (version != "1.0.0" && version != "1.0.1") ||
					ev.GetColumns().GetUserName() != "u"+strconv.FormatUint(i, 10) || ev.GetParseError() != "" {
					t.Errorf("dòng %d: parser %q %q, user %q, parse_error %q", i, ev.GetParser(), version,
						ev.GetColumns().GetUserName(), ev.GetParseError())
					return
				}
				processed.Add(1)
			}
		})
	}
	for i := range swaps {
		before := processed.Load()
		table.set(appLogin([]string{"1.0.1", "1.0.0"}[i%2]))
		// Chờ ít nhất một dòng đi qua giữa hai lần đổi, để 200 lần đổi thật sự nằm dưới tải.
		for processed.Load() == before && !t.Failed() {
			time.Sleep(10 * time.Microsecond)
		}
	}
	close(done)
	wg.Wait()
	if got, want := processed.Load(), next.Load(); got != want {
		t.Errorf("số sự kiện %d, số dòng đã đưa vào %d", got, want)
	}
}

// TestParsers_BrokenKeepsPrevious khoá cách xử lý một bản chụp mang tệp không biên dịch được: riêng parser đó giữ bản
// đang chạy và được đếm; parser chưa từng chạy được thì dòng của nó ra Base Event no_parser, không mất.
func TestParsers_BrokenKeepsPrevious(t *testing.T) {
	t.Parallel()
	broken := parsers.File{Name: "app-login", Source: "id: app-login\nversion: nope\n"}
	for _, tt := range []struct {
		name        string
		before      []parsers.File
		after       []parsers.File
		wantVersion string
		wantError   string
		wantErrors  float64
	}{
		{
			name: "bản mới hỏng thì giữ bản cũ", before: []parsers.File{appLogin("1.0.0")}, after: []parsers.File{broken},
			wantVersion: "1.0.0", wantErrors: 1,
		},
		{name: "hỏng ngay từ đầu thì không có parser", after: []parsers.File{broken}, wantError: "no_parser", wantErrors: 1},
		{
			name: "id trong tệp khác tên đã lưu", before: []parsers.File{appLogin("1.0.0")},
			after:       []parsers.File{{Name: "app-login", Source: "id: khac\nversion: 1.0.0\nauthor: a\nlicense: MIT\nread: [syslog]\ncases:\n  - name: ca\n    when: {field: msg, eq: x}\n    class: 3002\n    activity: 1\n    set: {}\n"}},
			wantVersion: "1.0.0", wantErrors: 1,
		},
		{name: "bị gỡ khỏi bảng thì thôi chạy", before: []parsers.File{appLogin("1.0.0")}, wantError: "no_parser"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			table := newFakeParsers(tt.before...)
			n, reg := appNormalizer(t, table)
			process(t, n, appLine(t, 0))
			table.set(tt.after...)

			ev := process(t, n, appLine(t, 1)).Event
			if ev == nil || ev.GetParserVersion() != tt.wantVersion || ev.GetParseError() != tt.wantError {
				t.Fatalf("parser_version %q, parse_error %q; muốn %q, %q",
					ev.GetParserVersion(), ev.GetParseError(), tt.wantVersion, tt.wantError)
			}
			if len(ev.GetRawData()) == 0 {
				t.Error("sự kiện mất dòng gốc")
			}
			if got := counterValue(t, reg, "siem_parser_compile_errors_total"); got != tt.wantErrors {
				t.Errorf("siem_parser_compile_errors_total = %v, muốn %v", got, tt.wantErrors)
			}
		})
	}
}
