package geoupdate

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb/mmdbtest"
	"github.com/duongbui234/siem-go/internal/platform/egress"
)

// today là ngày "hiện tại" của các bài thử không chạy trên giờ giả.
var today = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

// database dựng một tệp MMDB của loại kind, có networks dải /24, dựng ngày đầu của month. Số dải quyết số nút của cây.
func database(t testing.TB, kind enrich.Kind, month string, networks int) []byte {
	t.Helper()
	built, err := time.Parse(monthLayout, month)
	if err != nil {
		t.Fatal(err)
	}
	f := mmdbtest.File{Type: "DBIP-City-Lite", Built: built}
	if kind == enrich.ASN {
		f.Type = "DBIP-ASN-Lite (compat=GeoLite2-ASN)"
	}
	for i := range networks {
		f.Networks = append(f.Networks, mmdbtest.Network{
			Prefix: "8." + strconv.Itoa(i/256) + "." + strconv.Itoa(i%256) + ".0/24",
			Record: map[string]any{"month": month},
		})
	}
	return mmdbtest.Build(f)
}

// packed nén data bằng gzip, như DB-IP phát hành.
func packed(t testing.TB, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// reply là câu trả lời của nguồn giả cho một tên tệp. status 0 là 200; unsized là không báo Content-Length.
type reply struct {
	status  int
	body    []byte
	unsized bool
	err     error
}

// source là nguồn tải giả trong bộ nhớ: không mở cổng nào, nên chạy được trên giờ giả của synctest. Tên không có trong
// files trả 404.
type source struct {
	mu        sync.Mutex
	files     map[string]reply
	requested []string
}

// publish đặt bản month của kind.
func (s *source) publish(t testing.TB, kind enrich.Kind, month string, networks int) {
	t.Helper()
	s.set(remoteName(kind, month), reply{body: packed(t, database(t, kind, month, networks))})
}

// set đặt câu trả lời cho một tên tệp.
func (s *source) set(name string, r reply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files == nil {
		s.files = map[string]reply{}
	}
	s.files[name] = r
}

// take trả các tên đã xin từ lần gọi take trước.
func (s *source) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.requested
	s.requested = nil
	return out
}

// Do cài Doer.
func (s *source) Do(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := path.Base(req.URL.Path)
	s.requested = append(s.requested, name)
	r, ok := s.files[name]
	switch {
	case !ok:
		r = reply{status: http.StatusNotFound}
	case r.err != nil:
		return nil, r.err
	case r.status == 0:
		r.status = http.StatusOK
	}
	resp := &http.Response{StatusCode: r.status, Body: io.NopCloser(bytes.NewReader(r.body)), ContentLength: int64(len(r.body))}
	if r.unsized {
		resp.ContentLength = -1
	}
	return resp, nil
}

// bench là một Updater trên thư mục tạm, cùng thứ để xem nó đã làm gì. Thư mục geoip chưa tồn tại lúc đầu.
type bench struct {
	u     *Updater
	files []File
	src   *source
	log   *strings.Builder
	reg   *prometheus.Registry
}

// newBench dựng Updater cho cả hai loại, xin từ một nguồn giả, "hôm nay" là today.
func newBench(t testing.TB) *bench {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "geoip")
	b := &bench{
		files: []File{{enrich.City, filepath.Join(dir, "city.mmdb")}, {enrich.ASN, filepath.Join(dir, "asn.mmdb")}},
		src:   &source{}, log: &strings.Builder{}, reg: prometheus.NewRegistry(),
	}
	m, err := NewMetrics(b.reg)
	if err != nil {
		t.Fatal(err)
	}
	b.u = New(Config{URL: "https://example.test/free/", Files: b.files, HTTP: b.src, Log: slog.New(slog.NewTextHandler(b.log, nil)), Metrics: m})
	b.u.now = func() time.Time { return today }
	return b
}

// downloads đọc bộ đếm tải của một loại và một kết quả.
func (b *bench) downloads(t testing.TB, kind enrich.Kind, o Outcome) float64 {
	t.Helper()
	families, err := b.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			// Nhãn xếp theo tên: db rồi result.
			if m.GetLabel()[0].GetValue() == string(kind) && m.GetLabel()[1].GetValue() == string(o) {
				return m.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("no counter for %s %s", kind, o)
	return 0
}

// read đọc một tệp; không có thì trả nil.
func read(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong thư mục tạm của bài thử
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return data
}

// names trả tên mọi tệp trong thư mục của path.
func names(t testing.TB, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.Name()
	}
	return out
}

// outcomes rút kết quả và tháng của từng tệp thành một chuỗi, để so cả lượt một lần.
func outcomes(results []Result) string {
	var out []string
	for _, r := range results {
		out = append(out, string(r.File.Kind)+":"+string(r.Outcome)+":"+r.Month)
	}
	return strings.Join(out, " ")
}

// TestGeoUpdate_Months đi qua một đời tệp: lần tải đầu, không gọi mạng khi đã có bản tháng này, sang tháng mà nguồn chưa
// phát hành, rồi phát hành, và -force.
func TestGeoUpdate_Months(t *testing.T) {
	b := newBench(t)
	b.src.publish(t, enrich.City, "2026-12", 64)
	b.src.publish(t, enrich.ASN, "2026-12", 64)

	steps := []struct {
		name      string
		now       time.Time
		publish   string // tháng phát hành trước lượt này; rỗng là không
		force     bool
		want      string
		requested []string
	}{
		{
			name: "lần đầu", now: today, want: "city:updated:2026-12 asn:updated:2026-12",
			requested: []string{"dbip-city-lite-2026-12.mmdb.gz", "dbip-asn-lite-2026-12.mmdb.gz"},
		},
		{name: "đã có bản tháng này", now: today, want: "city:current:2026-12 asn:current:2026-12"},
		{
			name: "tháng mới chưa phát hành", now: today.AddDate(0, 0, 3), want: "city:not_published:2026-12 asn:not_published:2026-12",
			requested: []string{"dbip-city-lite-2027-01.mmdb.gz", "dbip-asn-lite-2027-01.mmdb.gz"},
		},
		{
			name: "phát hành rồi", now: today.AddDate(0, 0, 4), publish: "2027-01", want: "city:updated:2027-01 asn:updated:2027-01",
			requested: []string{"dbip-city-lite-2027-01.mmdb.gz", "dbip-asn-lite-2027-01.mmdb.gz"},
		},
		{
			name: "force", now: today.AddDate(0, 0, 4), force: true, want: "city:updated:2027-01 asn:updated:2027-01",
			requested: []string{"dbip-city-lite-2027-01.mmdb.gz", "dbip-asn-lite-2027-01.mmdb.gz"},
		},
	}
	for _, step := range steps {
		if step.publish != "" {
			b.src.publish(t, enrich.City, step.publish, 64)
			b.src.publish(t, enrich.ASN, step.publish, 64)
		}
		b.u.now = func() time.Time { return step.now }
		if got := outcomes(b.u.Update(t.Context(), step.force)); got != step.want {
			t.Fatalf("%s: %q, want %q\n%s", step.name, got, step.want, b.log)
		}
		if got := b.src.take(); !slices.Equal(got, step.requested) {
			t.Errorf("%s: requested %v, want %v", step.name, got, step.requested)
		}
	}
	for _, f := range b.files {
		r, err := mmdb.Open(f.Path)
		if err != nil || enrich.CheckType(f.Kind, r.Metadata().DatabaseType) != nil {
			t.Fatalf("%s: %v", f.Path, err)
		}
		if got := string(read(t, f.Path+editionSuffix)); got != "2027-01\n" {
			t.Errorf("edition of %s = %q", f.Kind, got)
		}
		info, err := os.Stat(f.Path)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("mode of %s = %v, %v", f.Kind, info.Mode(), err)
		}
	}
	if got := names(t, b.files[0].Path); len(got) != 4 {
		t.Errorf("directory holds %v, want two databases and two editions", got)
	}
	for o, want := range map[Outcome]float64{Updated: 3, NotPublished: 1, Failed: 0} {
		if got := b.downloads(t, enrich.City, o); got != want {
			t.Errorf("downloads{city,%s} = %v, want %v", o, got, want)
		}
	}
}

// TestGeoUpdate_FirstDownload kiểm lúc chưa có tệp nào: bản tháng này chưa phát hành thì lấy bản tháng trước, kể cả khi
// "hôm nay" là ngày 31; cả hai đều không có thì báo lỗi và chỉ chỗ cần xem.
func TestGeoUpdate_FirstDownload(t *testing.T) {
	t.Run("lùi một tháng", func(t *testing.T) {
		b := newBench(t)
		b.u.now = func() time.Time { return time.Date(2027, 3, 31, 12, 0, 0, 0, time.UTC) }
		b.src.publish(t, enrich.City, "2027-02", 4)
		b.src.publish(t, enrich.ASN, "2027-02", 4)
		if got := outcomes(b.u.Update(t.Context(), false)); got != "city:updated:2027-02 asn:updated:2027-02" {
			t.Fatalf("Update = %q\n%s", got, b.log)
		}
		if got := b.src.take()[:2]; !slices.Equal(got, []string{"dbip-city-lite-2027-03.mmdb.gz", "dbip-city-lite-2027-02.mmdb.gz"}) {
			t.Errorf("requested %v", got)
		}
		if got := outcomes(b.u.Update(t.Context(), false)); got != "city:not_published:2027-02 asn:not_published:2027-02" {
			t.Errorf("next round = %q", got)
		}
	})
	t.Run("không tháng nào có", func(t *testing.T) {
		b := newBench(t)
		results := b.u.Update(t.Context(), false)
		if got := outcomes(results); got != "city:failed: asn:failed:" {
			t.Fatalf("Update = %q", got)
		}
		if !strings.Contains(results[0].Err.Error(), "check enrich.geoip.url") {
			t.Errorf("err = %v", results[0].Err)
		}
		if got := b.downloads(t, enrich.City, Failed); got != 1 {
			t.Errorf("downloads{city,failed} = %v, want 1", got)
		}
	})
}

// recorder giữ lại nguyên các yêu cầu đi qua nó rồi giao cho nguồn giả trả lời.
type recorder struct {
	next     Doer
	requests []*http.Request
}

// Do cài Doer.
func (r *recorder) Do(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req)
	return r.next.Do(req)
}

// TestGeoUpdate_RequestCarriesNothing_T72 khoá đúng những gì rời máy trong một lần tải: GET không thân, địa chỉ là
// url đã khai cộng tên tệp của tháng, và hai header cố định. Ai thêm một mã bản cài, số phiên bản hay một header khác
// thì bài này đỏ, để việc đó được quyết chứ không lọt vào.
func TestGeoUpdate_RequestCarriesNothing_T72(t *testing.T) {
	b := newBench(t)
	b.src.publish(t, enrich.City, "2026-12", 4)
	b.src.publish(t, enrich.ASN, "2026-12", 4)
	sent := &recorder{next: b.src}
	b.u.http = sent
	b.u.Update(t.Context(), false)

	var urls []string
	for _, req := range sent.requests {
		urls = append(urls, req.URL.String())
		if req.Method != http.MethodGet || req.Body != http.NoBody {
			t.Errorf("%s with body %v, want GET without one", req.Method, req.Body)
		}
		want := http.Header{"User-Agent": {"siem-go"}, "Accept-Encoding": {"identity"}}
		if !reflect.DeepEqual(req.Header, want) {
			t.Errorf("headers = %v, want %v", req.Header, want)
		}
	}
	want := []string{
		"https://example.test/free/dbip-city-lite-2026-12.mmdb.gz",
		"https://example.test/free/dbip-asn-lite-2026-12.mmdb.gz",
	}
	if !slices.Equal(urls, want) {
		t.Errorf("requested %v, want %v", urls, want)
	}
}

// TestGeoUpdate_Rejected_INV15 đưa cho Updater đủ kiểu tải hỏng khi đang có một tệp tốt. Kiểu nào cũng là Failed, tệp và
// tháng cũ nguyên vẹn, không còn tệp tạm.
func TestGeoUpdate_Rejected_INV15(t *testing.T) {
	old := database(t, enrich.City, "2026-11", 1024)
	good := database(t, enrich.City, "2026-12", 1024)
	gz := packed(t, good)
	badSum := slices.Clone(gz)
	badSum[len(badSum)-6] ^= 0xff // bốn byte CRC-32 đứng trước bốn byte độ dài ở cuối

	tests := []struct {
		name  string
		reply reply
		limit int64 // 0 là trần thật
		want  string
	}{
		{name: "chuyển hướng", reply: reply{status: http.StatusFound}, want: "unexpected status 302"},
		{name: "lỗi máy chủ", reply: reply{status: http.StatusInternalServerError}, want: "unexpected status 500"},
		{name: "mất mạng", reply: reply{err: errors.New("connection reset")}, want: "connection reset"},
		{name: "không phải gzip", reply: reply{body: []byte("<html>sorry</html>")}, want: "not a gzip file"},
		{name: "gzip cụt", reply: reply{body: gz[:len(gz)/2]}, want: "unexpected EOF"},
		{name: "sai tổng kiểm", reply: reply{body: badSum}, want: "invalid checksum"},
		{name: "quá trần theo Content-Length", reply: reply{body: gz}, limit: int64(len(gz)) - 1, want: "larger than"},
		// Thành viên gzip rỗng nối nhau không bung ra byte nào, nên chỉ trần của phần nén chặn được.
		{name: "gzip rỗng nối mãi, không báo độ dài", reply: reply{body: bytes.Repeat(packed(t, nil), 100), unsized: true}, limit: 1000, want: "too large"},
		{name: "bung ra quá trần", reply: reply{body: gz}, limit: int64(len(good)) - 1, want: "decompressed file is larger"},
		{name: "rác trong gzip", reply: reply{body: packed(t, []byte("not a database"))}, want: "corrupt mmdb"},
		{name: "sai loại", reply: reply{body: packed(t, database(t, enrich.ASN, "2026-12", 1024))}, want: "is not a city database"},
		{name: "co quá nửa", reply: reply{body: packed(t, database(t, enrich.City, "2026-12", 2))}, want: "search tree nodes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newBench(t)
			city := b.files[0]
			b.u.files = b.files[:1]
			if err := os.MkdirAll(filepath.Dir(city.Path), 0o750); err != nil {
				t.Fatal(err)
			}
			mmdbtest.WriteBytes(t, city.Path, old)
			if err := os.WriteFile(city.Path+editionSuffix, []byte("2026-11\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.limit != 0 {
				b.u.limit = tt.limit
			}
			b.src.set(remoteName(enrich.City, "2026-12"), tt.reply)

			results := b.u.Update(t.Context(), false)
			if got := outcomes(results); got != "city:failed:2026-11" {
				t.Fatalf("Update = %q\n%s", got, b.log)
			}
			if !strings.Contains(results[0].Err.Error(), tt.want) {
				t.Errorf("err = %v, want it to mention %q", results[0].Err, tt.want)
			}
			if strings.Contains(results[0].Err.Error(), "example.test") {
				t.Errorf("err carries the URL: %v", results[0].Err)
			}
			if !bytes.Equal(read(t, city.Path), old) || string(read(t, city.Path+editionSuffix)) != "2026-11\n" {
				t.Error("the old database or its edition changed")
			}
			if got := names(t, city.Path); len(got) != 2 {
				t.Errorf("directory holds %v, want the old database and its edition", got)
			}
			if got := b.downloads(t, enrich.City, Failed); got != 1 {
				t.Errorf("downloads{city,failed} = %v, want 1", got)
			}
		})
	}
}

// TestGeoUpdate_Repairs: tệp trên đĩa bị cắt cụt mà .edition vẫn ghi tháng này thì tải lại, không chờ tháng sau.
func TestGeoUpdate_Repairs(t *testing.T) {
	b := newBench(t)
	b.u.files = b.files[:1]
	city := b.files[0]
	b.src.publish(t, enrich.City, "2026-12", 64)
	b.u.Update(t.Context(), false)
	whole := read(t, city.Path)
	if err := os.WriteFile(city.Path, whole[:len(whole)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(b.u.Update(t.Context(), false)); got != "city:updated:2026-12" {
		t.Fatalf("Update = %q\n%s", got, b.log)
	}
	if !bytes.Equal(read(t, city.Path), whole) {
		t.Error("the database was not restored")
	}
}

// TestGeoUpdate_StaleTemp: tệp tạm của một lần tải chết từ lâu được dọn; tệp tạm vừa ghi, có thể của một lần tải đang
// chạy, thì để yên.
func TestGeoUpdate_StaleTemp(t *testing.T) {
	b := newBench(t)
	b.u.files = b.files[:1]
	city := b.files[0]
	b.u.now = time.Now
	month := time.Now().UTC().Format(monthLayout)
	b.src.publish(t, enrich.City, month, 4)
	if err := os.MkdirAll(filepath.Dir(city.Path), 0o750); err != nil {
		t.Fatal(err)
	}
	stale, fresh := city.Path+".1.tmp", city.Path+".2.tmp"
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-2 * staleTemp)
	if err := os.Chtimes(stale, old, old); err != nil {
		t.Fatal(err)
	}
	b.u.Update(t.Context(), false)
	got := names(t, city.Path)
	if slices.Contains(got, filepath.Base(stale)) || !slices.Contains(got, filepath.Base(fresh)) {
		t.Errorf("directory holds %v, want the fresh temporary file only", got)
	}
}

// TestGeoUpdate_InternalAddress_T37 đi qua egress thật tới một máy chủ trên loopback: không khai egress.allow thì bị chặn
// và máy chủ không nhận lời gọi nào; khai rồi thì tải được, và chuyển hướng vẫn không được theo.
func TestGeoUpdate_InternalAddress_T37(t *testing.T) {
	body := packed(t, database(t, enrich.City, "2026-12", 4))
	var hits, followed atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch {
		case strings.HasPrefix(r.URL.Path, "/moved/"):
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case r.URL.Path == "/elsewhere":
			followed.Add(1)
		default:
			_, _ = w.Write(body)
		}
	}))
	defer server.Close()

	tests := []struct {
		name, url string
		allow     []netip.Prefix
		want      string
		blocked   bool
		hits      int32
	}{
		{name: "không khai egress.allow", url: server.URL, want: "city:failed:", blocked: true},
		{name: "khai egress.allow", url: server.URL, allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, want: "city:updated:2026-12", hits: 1},
		{name: "chuyển hướng", url: server.URL + "/moved", allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, want: "city:failed:", hits: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hits.Store(0)
			u := New(Config{
				URL: tt.url, Files: []File{{enrich.City, filepath.Join(t.TempDir(), "city.mmdb")}},
				HTTP: egress.New(egress.Config{Allow: tt.allow, Timeout: Timeout}), Log: slog.New(slog.DiscardHandler),
			})
			u.now = func() time.Time { return today }
			results := u.Update(t.Context(), false)
			if got := outcomes(results); got != tt.want {
				t.Fatalf("Update = %q, want %q (%v)", got, tt.want, results[0].Err)
			}
			if got := errors.Is(results[0].Err, egress.ErrBlocked); got != tt.blocked {
				t.Errorf("blocked = %v, want %v: %v", got, tt.blocked, results[0].Err)
			}
			if got := hits.Load(); got != tt.hits {
				t.Errorf("server saw %d requests, want %d", got, tt.hits)
			}
		})
	}
	if followed.Load() != 0 {
		t.Error("the redirect was followed")
	}
}

// TestWait ghim lịch lùi: 6 giờ khi không hỏng; hỏng thì 5 phút, gấp đôi, không quá 24 giờ.
func TestWait(t *testing.T) {
	tests := map[int]time.Duration{
		0: 6 * time.Hour, 1: 5 * time.Minute, 2: 10 * time.Minute, 3: 20 * time.Minute, 9: 21*time.Hour + 20*time.Minute,
		10: 24 * time.Hour, 1000: 24 * time.Hour,
	}
	for failures, want := range tests {
		if got := wait(failures); got != want {
			t.Errorf("wait(%d) = %v, want %v", failures, got, want)
		}
	}
}

// timed là Doer giả ghi lại lúc mỗi lời gọi tới, trên giờ giả của synctest, và trả lời theo số thứ tự.
type timed struct {
	start time.Time
	at    []time.Duration
	reply func(n int, req *http.Request) (*http.Response, error)
}

// Do cài Doer. Run gọi từ một goroutine, và bài thử chỉ đọc at sau synctest.Wait, nên không cần khoá.
func (d *timed) Do(req *http.Request) (*http.Response, error) {
	d.at = append(d.at, time.Since(d.start))
	return d.reply(len(d.at), req)
}

// answer dựng một câu trả lời HTTP trong bộ nhớ.
func answer(status int, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}
}

// TestGeoUpdate_Schedule chạy Run trên giờ giả: ba lượt hỏng giãn 5, 10, 20 phút, lượt tải được thì về nhịp 6 giờ.
func TestGeoUpdate_Schedule(t *testing.T) {
	file := File{enrich.City, filepath.Join(t.TempDir(), "city.mmdb")}
	// Giờ giả của synctest bắt đầu ở 2000-01-01.
	body := packed(t, database(t, enrich.City, "1999-12", 4))
	synctest.Test(t, func(t *testing.T) {
		doer := &timed{start: time.Now()}
		doer.reply = func(n int, req *http.Request) (*http.Response, error) {
			switch {
			case n <= 3:
				return answer(http.StatusBadGateway, nil), nil
			case strings.Contains(req.URL.Path, "1999-12"):
				return answer(http.StatusOK, body), nil
			default:
				return answer(http.StatusNotFound, nil), nil
			}
		}
		u := New(Config{URL: "https://example.test", Files: []File{file}, HTTP: doer, Log: slog.New(slog.DiscardHandler)})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			u.Run(ctx)
		}()
		time.Sleep(13 * time.Hour)
		synctest.Wait()
		cancel()
		<-done

		const m = time.Minute
		// Lượt thứ tư xin bản 2000-01 (404) rồi bản 1999-12 trong cùng một lúc; hai lượt sau xin bản 2000-01.
		want := []time.Duration{0, 5 * m, 15 * m, 35 * m, 35 * m, 6*time.Hour + 35*m, 12*time.Hour + 35*m}
		if !slices.Equal(doer.at, want) {
			t.Errorf("requests at %v, want %v", doer.at, want)
		}
	})
}

// blockedBody là thân trả lời không bao giờ tới hết cho tới khi lời gọi bị huỷ, như một đường truyền treo.
type blockedBody struct{ ctx context.Context }

// Read chờ tới khi lời gọi bị huỷ rồi trả lỗi của context.
func (b blockedBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

// Close không có gì để đóng.
func (blockedBody) Close() error { return nil }

// TestGeoUpdate_Shutdown: tắt tiến trình giữa lúc tải thì Run trả về, không để lại tệp tạm, và không tính là tải hỏng.
func TestGeoUpdate_Shutdown(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		reg := prometheus.NewRegistry()
		m, err := NewMetrics(reg)
		if err != nil {
			t.Fatal(err)
		}
		doer := &timed{start: time.Now(), reply: func(_ int, req *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: blockedBody{req.Context()}, ContentLength: -1}, nil
		}}
		var log strings.Builder
		u := New(Config{
			URL: "https://example.test", Files: []File{{enrich.City, filepath.Join(dir, "city.mmdb")}},
			HTTP: doer, Log: slog.New(slog.NewTextHandler(&log, nil)), Metrics: m,
		})
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			u.Run(ctx)
		}()
		synctest.Wait()
		cancel()
		<-done

		b := &bench{reg: reg}
		if n := b.downloads(t, enrich.City, Failed); n != 0 {
			t.Errorf("shutdown counted as a failed download: %v", n)
		}
		if log.Len() > 0 {
			t.Errorf("unexpected log:\n%s", log.String())
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Errorf("directory holds %v (%v), want nothing", entries, err)
		}
	})
}
