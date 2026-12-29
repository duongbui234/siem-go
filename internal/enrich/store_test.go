package enrich

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb/mmdbtest"
)

// probe là địa chỉ mà mọi tệp thành phố của các bài dưới đây đều có.
var probe = netip.MustParseAddr("8.0.0.1")

// cityBytes dựng một tệp thành phố có networks dải /24 từ 8.0.0.0, tất cả mang nước country, dựng lúc when. Số dải quyết
// số nút của cây, là thứ phép so "co quá nửa" nhìn. Cây của mmdbtest là IPv6 với IPv4 nằm dưới ::/96, nên tệp nào cũng
// có sẵn hơn 96 nút: muốn hai tệp chênh quá nửa thì phải chênh hàng trăm dải. Tệp thật có hàng triệu nút nên phần cố
// định đó không đáng kể.
func cityBytes(t testing.TB, country string, when time.Time, networks int) []byte {
	t.Helper()
	f := mmdbtest.File{Type: "DBIP-City-Lite", Built: when}
	for i := range networks {
		f.Networks = append(f.Networks, mmdbtest.Network{
			Prefix: "8." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256) + ".0/24",
			Record: map[string]any{"country": map[string]any{"iso_code": country}},
		})
	}
	return mmdbtest.Build(f)
}

// countryOf trả nước của probe theo bản đang dùng của s; rỗng khi không tra được.
func countryOf(s *Store) string {
	info, _ := s.Current().Lookup(probe)
	return info.Country
}

// problemOf trả tình trạng tệp thành phố của s.
func problemOf(t testing.TB, s *Store) Status {
	t.Helper()
	for _, st := range s.Status() {
		if st.Kind == City {
			return st
		}
	}
	t.Fatal("the store does not watch a city file")
	return Status{}
}

// TestEnrich_Shrunk_INV15 đi qua một đời tệp: bản đầu, bản co quá nửa bị từ chối, bản sai loại và bản rác bị từ chối, rồi
// bản đủ lớn được nhận. Mỗi lần từ chối giữ nguyên giá trị cũ và được đếm đúng một lần, kể cả khi xét lại nhiều lượt.
func TestEnrich_Shrunk_INV15(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	mmdbtest.WriteBytes(t, path, cityBytes(t, "AA", built, 1024))
	m, reg := newMetrics(t)
	var log strings.Builder
	s := Open(Files{City: path}, slog.New(slog.NewTextHandler(&log, nil)), m)
	if got := countryOf(s); got != "AA" {
		t.Fatalf("country = %q, want AA", got)
	}

	steps := []struct {
		name     string
		data     []byte
		problem  Problem
		country  string
		failures float64
	}{
		{name: "co quá nửa", data: cityBytes(t, "BB", built, 2), problem: ProblemShrunk, country: "AA", failures: 1},
		{name: "rác", data: []byte("not a database"), problem: ProblemBroken, country: "AA", failures: 2},
		{
			name:    "sai loại",
			data:    mmdbtest.Build(mmdbtest.File{Type: "DBIP-ASN-Lite", Built: built, Networks: []mmdbtest.Network{{Prefix: "8.0.0.0/8", Record: map[string]any{}}}}),
			problem: ProblemBroken, country: "AA", failures: 3,
		},
		{name: "đủ lớn", data: cityBytes(t, "CC", built, 768), problem: ProblemNone, country: "CC", failures: 3},
	}
	for _, step := range steps {
		mmdbtest.WriteBytes(t, path, step.data)
		s.Reload()
		s.Reload() // tệp không đổi: không đọc lại, không đếm thêm
		st := problemOf(t, s)
		if st.Problem != step.problem || st.Since.IsZero() != (step.problem == ProblemNone) {
			t.Errorf("%s: problem = %q since %v, want %q", step.name, st.Problem, st.Since, step.problem)
		}
		if got := countryOf(s); got != step.country {
			t.Errorf("%s: country = %q, want %q", step.name, got, step.country)
		}
		if n := metricValue(t, reg, "siem_geoip_reload_failures_total", "city"); n != step.failures {
			t.Errorf("%s: reload failures = %v, want %v", step.name, n, step.failures)
		}
	}
	for _, want := range []string{"the previous one stays in use", "search tree nodes"} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, log.String())
		}
	}
}

// TestShrunk ghim đúng ngưỡng "giảm quá nửa": còn đúng một nửa thì nhận, kém một nút là từ chối.
func TestShrunk(t *testing.T) {
	tests := []struct {
		next, current int
		want          bool
	}{
		{100, 100, false},
		{200, 100, false},
		{50, 100, false},
		{49, 100, true},
		{2, 5, true},
		{3, 5, false},
		{0, 0, false},
	}
	for _, tt := range tests {
		got := Shrunk(mmdb.Metadata{NodeCount: tt.next}, mmdb.Metadata{NodeCount: tt.current})
		if got != tt.want {
			t.Errorf("Shrunk(%d, %d) = %v, want %v", tt.next, tt.current, got, tt.want)
		}
	}
}

// TestEnrich_SwapUnderLoad_INV15 đổi tệp hai trăm lần trong lúc tám goroutine tra không ngừng, xen cả tệp hỏng. Mỗi lần
// tra phải thấy trọn một bản: nước và tên bản dữ liệu đi đúng cặp, không bao giờ rỗng. Chạy với -race để bắt việc đọc
// ghi chung không khoá.
func TestEnrich_SwapUnderLoad_INV15(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	files := []struct {
		country, version string
		data             []byte
	}{
		{"AA", "dbip-2026-12", cityBytes(t, "AA", built, 8)},
		{"BB", "dbip-2027-01", cityBytes(t, "BB", built.AddDate(0, 1, 0), 8)},
	}
	mmdbtest.WriteBytes(t, path, files[0].data)
	m, _ := newMetrics(t)
	s := Open(Files{City: path}, slog.New(slog.DiscardHandler), m)

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				info, ok := s.Current().Lookup(probe)
				pair := info.Country + " " + info.Version
				if !ok || (pair != "AA dbip-2026-12" && pair != "BB dbip-2027-01") {
					t.Errorf("Lookup = %+v, %v; want a whole database", info, ok)
					return
				}
				s.Status()
			}
		})
	}
	for i := range 200 {
		next := files[(i+1)%2]
		if i%5 == 0 {
			mmdbtest.WriteBytes(t, path, next.data[:len(next.data)/2])
			s.Reload()
		}
		mmdbtest.WriteBytes(t, path, next.data)
		s.Reload()
		if got := countryOf(s); got != next.country {
			t.Errorf("swap %d: country = %q, want %q", i, got, next.country)
			break
		}
	}
	close(stop)
	readers.Wait()
}

// TestEnrich_FileAppearsAndGoes_INV15: chưa có tệp thì trống và báo thiếu; có tệp thì nạp; xoá tệp thì vẫn dùng bản trong
// RAM và báo thiếu; tệp quay lại thì hết báo. Thiếu tệp không đếm là lỗi nạp.
func TestEnrich_FileAppearsAndGoes_INV15(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	m, reg := newMetrics(t)
	var log strings.Builder
	s := Open(Files{City: path}, slog.New(slog.NewTextHandler(&log, nil)), m)

	check := func(step string, problem Problem, country string) {
		t.Helper()
		st := problemOf(t, s)
		if st.Problem != problem || st.Since.IsZero() != (problem == ProblemNone) || st.Path != path {
			t.Errorf("%s: status = %+v, want problem %q", step, st, problem)
		}
		if got := countryOf(s); got != country {
			t.Errorf("%s: country = %q, want %q", step, got, country)
		}
	}
	check("chưa có tệp", ProblemMissing, "")
	since := problemOf(t, s).Since
	s.Reload()
	if got := problemOf(t, s).Since; !got.Equal(since) {
		t.Errorf("since moved from %v to %v while the file stayed missing", since, got)
	}

	data := cityBytes(t, "AA", built, 4)
	mmdbtest.WriteBytes(t, path, data)
	s.Reload()
	check("có tệp", ProblemNone, "AA")
	if st := problemOf(t, s); !st.Built.Equal(built) {
		t.Errorf("built = %v, want %v", st.Built, built)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.Reload()
	check("xoá tệp", ProblemMissing, "AA")
	if !strings.Contains(log.String(), "the copy in memory stays in use") {
		t.Errorf("log does not say the copy stays:\n%s", log.String())
	}

	mmdbtest.WriteBytes(t, path, data)
	s.Reload()
	check("tệp quay lại", ProblemNone, "AA")
	if n := metricValue(t, reg, "siem_geoip_reload_failures_total", "city"); n != 0 {
		t.Errorf("reload failures = %v, want 0", n)
	}
}

// TestEnrich_Watch chạy vòng canh trên giờ giả của synctest: tệp đặt vào sau khi tiến trình chạy được nạp trong một nhịp,
// và huỷ ctx thì vòng dừng.
func TestEnrich_Watch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	data := cityBytes(t, "AA", built, 4)
	synctest.Test(t, func(t *testing.T) {
		m, _ := newMetrics(t)
		s := Open(Files{City: path}, slog.New(slog.DiscardHandler), m)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.Watch(ctx)
		}()

		mmdbtest.WriteBytes(t, path, data)
		time.Sleep(reloadEvery - time.Second)
		synctest.Wait()
		if got := countryOf(s); got != "" {
			t.Errorf("loaded before the tick: %q", got)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if got := countryOf(s); got != "AA" {
			t.Errorf("country after one tick = %q, want AA", got)
		}
		cancel()
		<-done
	})
}

// TestEnrich_NoFiles: không khai tệp nào thì không có gì để canh, và tra cứu trả trống.
func TestEnrich_NoFiles(t *testing.T) {
	m, _ := newMetrics(t)
	s := Open(Files{}, slog.New(slog.DiscardHandler), m)
	s.Reload()
	if st := s.Status(); len(st) != 0 {
		t.Errorf("Status = %+v, want none", st)
	}
	if info, ok := s.Current().Lookup(probe); ok {
		t.Errorf("Lookup = %+v, want nothing", info)
	}
}
