package loggen

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// testToken là token giả của test; không lỗi nào được chép nó ra.
const testToken = "sgo_test-token"

// sent là một yêu cầu mà máy chủ giả đã nhận.
type sent struct {
	key  string
	body string
	auth string
}

// fakeDoor là cửa nhận giả chạy trong bộ nhớ, dùng làm Transport. synctest cần vậy: goroutine chờ
// socket thật không bị coi là "đang đứng", nên đồng hồ giả sẽ không chạy.
type fakeDoor struct {
	// answer trả lời yêu cầu thứ n (đếm từ 0) có lines dòng.
	answer func(n, lines int) (reply, error)

	mu   sync.Mutex
	got  []sent
	when []time.Time
}

// RoundTrip ghi lại yêu cầu rồi trả lời theo answer.
func (f *fakeDoor) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil { // nil khi client đổi POST thành GET lúc đi theo chuyển hướng
		var err error
		body, err = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	n := len(f.got)
	f.got = append(f.got, sent{key: r.Header.Get("Idempotency-Key"), body: string(body), auth: r.Header.Get("Authorization")})
	f.when = append(f.when, time.Now())
	f.mu.Unlock()
	a, err := f.answer(n, strings.Count(string(body), "\n"))
	if err != nil {
		return nil, err
	}
	header := a.header.Clone()
	if header == nil {
		header = http.Header{}
	}
	return &http.Response{StatusCode: a.status, Header: header, Body: io.NopCloser(strings.NewReader(a.body))}, nil
}

// requests trả bản sao các yêu cầu đã nhận.
func (f *fakeDoor) requests() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.got...)
}

// gaps trả khoảng cách giữa hai yêu cầu liên tiếp, theo đồng hồ của bubble.
func (f *fakeDoor) gaps() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []time.Duration
	for i := 1; i < len(f.when); i++ {
		out = append(out, f.when[i].Sub(f.when[i-1]))
	}
	return out
}

// reply là câu trả lời mà cửa giả sẽ đóng thành *http.Response.
type reply struct {
	status int
	header http.Header
	body   string
}

// ok là câu trả lời 200 nhận đủ lines dòng.
func ok(lines int) reply {
	return reply{status: http.StatusOK, body: fmt.Sprintf(`{"batch":"b","accepted":%d}`, lines)}
}

// tokenFile ghi content ra một tệp tạm và trả đường dẫn.
func tokenFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// testSender dựng HTTPSender nối vào cửa giả, một goroutine gửi để thứ tự yêu cầu cố định.
func testSender(t *testing.T, door http.RoundTripper, edit func(*HTTPConfig)) *HTTPSender {
	t.Helper()
	cfg := HTTPConfig{
		URL: "http://127.0.0.1:8444/ingest", TokenFile: tokenFile(t, testToken+"\n"),
		Batch: 100, Clients: 1, Resend: 1, Timeout: 30 * time.Second, Transport: door,
	}
	if edit != nil {
		edit(&cfg)
	}
	s, err := NewHTTPSender(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// attackRecords là n bản ghi tấn công khác nhau, đã đóng kênh: Send gửi hết rồi trả về.
func attackRecords(n int) <-chan Record {
	ch := make(chan Record, n)
	for i := range n {
		ch <- Record{
			Time: time.Date(2026, 12, 24, 9, 0, i, 0, time.UTC), Host: "bastion-01", App: "sshd", Kind: KindSSHD,
			Scenario: "ssh-bruteforce", SrcIP: "45.9.1.2", Message: fmt.Sprintf("Failed password for root from 45.9.1.2 port %d ssh2", i),
		}
	}
	close(ch)
	return ch
}

// truthBatches đếm dòng đáp án: số dòng tấn công và tổng accepted_lines.
func truthBatches(t *testing.T, truth string) (attacks, accepted int) {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(truth))
	for {
		var line struct {
			Scenario string `json:"scenario"`
			SrcIP    string `json:"src_ip"`
			Lines    int    `json:"accepted_lines"`
		}
		if err := dec.Decode(&line); errors.Is(err, io.EOF) {
			return attacks, accepted
		} else if err != nil {
			t.Fatal(err)
		}
		if line.Scenario != "" {
			if line.SrcIP != "45.9.1.2" {
				t.Errorf("src_ip = %q, muốn 45.9.1.2", line.SrcIP)
			}
			attacks++
		}
		accepted += line.Lines
	}
}

// Hai lần 503 rồi 200: cả ba yêu cầu cùng mã lô, cùng byte; chờ đúng Retry-After; đáp án ghi một lần.
func TestHTTPSender_RetriesSameBytes_INV11(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(n, lines int) (reply, error) {
			if n < 2 {
				return reply{status: http.StatusServiceUnavailable, header: http.Header{"Retry-After": {"3"}}}, nil
			}
			return ok(lines), nil
		}}
		var truth strings.Builder
		st, err := testSender(t, door, nil).Send(t.Context(), &truth, RFC5424{}, attackRecords(3))
		if err != nil {
			t.Fatal(err)
		}
		got := door.requests()
		if len(got) != 3 {
			t.Fatalf("số yêu cầu = %d, muốn 3", len(got))
		}
		if got[0].key == "" || got[0].auth != "Bearer "+testToken || strings.Count(got[0].body, "\n") != 3 {
			t.Errorf("yêu cầu đầu = %+v, muốn có mã lô, token và 3 dòng", got[0])
		}
		for _, later := range got[1:] {
			if diff := cmp.Diff(got[0], later, cmp.AllowUnexported(sent{})); diff != "" {
				t.Errorf("lần gửi lại khác lần đầu (-đầu +sau):\n%s", diff)
			}
		}
		if diff := cmp.Diff([]time.Duration{3 * time.Second, 3 * time.Second}, door.gaps()); diff != "" {
			t.Errorf("khoảng chờ (-muốn +có):\n%s", diff)
		}
		if attacks, accepted := truthBatches(t, truth.String()); attacks != 3 || accepted != 3 {
			t.Errorf("đáp án = %d dòng tấn công, %d dòng đã nhận; muốn 3 và 3", attacks, accepted)
		}
		if st.Total != 3 || st.Batches != 1 || st.Requests != 3 || st.Retries != 2 {
			t.Errorf("stats = %+v, muốn 3 dòng, 1 lô, 3 yêu cầu, 2 lần thử lại", st)
		}
	})
}

// -resend 3 gửi mỗi lô ba lần, cùng mã và cùng byte, nhưng đáp án và số đếm chỉ tính một lần.
func TestHTTPSender_Resend_INV11(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(_, lines int) (reply, error) { return ok(lines), nil }}
		var truth strings.Builder
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch, c.Resend = 2, 3 })
		st, err := s.Send(t.Context(), &truth, RFC5424{}, attackRecords(3)) // hai lô: 2 dòng và 1 dòng
		if err != nil {
			t.Fatal(err)
		}
		got := door.requests()
		if len(got) != 6 {
			t.Fatalf("số yêu cầu = %d, muốn 6", len(got))
		}
		if got[0] != got[1] || got[0] != got[2] || got[3] != got[4] || got[3] != got[5] || got[0].key == got[3].key {
			t.Errorf("muốn ba lần giống nhau cho mỗi lô và hai lô khác mã: %+v", got)
		}
		if attacks, accepted := truthBatches(t, truth.String()); attacks != 3 || accepted != 3 {
			t.Errorf("đáp án = %d, %d; muốn 3, 3", attacks, accepted)
		}
		if st.Total != 3 || st.Batches != 2 || st.Requests != 6 || st.Retries != 0 {
			t.Errorf("stats = %+v", st)
		}
	})
}

// Mất kết nối, 429 không có Retry-After và 502 của proxy: chờ 1, 2, 4, 8, 16, 30, 30 giây.
func TestHTTPSender_Backoff(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(n, lines int) (reply, error) {
			switch n {
			case 7:
				return ok(lines), nil
			case 2:
				return reply{status: http.StatusTooManyRequests}, nil
			case 3:
				return reply{status: http.StatusBadGateway, header: http.Header{"Retry-After": {"soon"}}, body: "<html>"}, nil
			default:
				return reply{}, &net.OpError{Op: "dial", Err: errors.New("connection refused")}
			}
		}}
		if _, err := testSender(t, door, nil).Send(t.Context(), nil, RFC5424{}, attackRecords(1)); err != nil {
			t.Fatal(err)
		}
		var want []time.Duration
		for _, secs := range []int{1, 2, 4, 8, 16, 30, 30} {
			want = append(want, time.Duration(secs)*time.Second)
		}
		if diff := cmp.Diff(want, door.gaps()); diff != "" {
			t.Errorf("khoảng chờ (-muốn +có):\n%s", diff)
		}
	})
}

// Câu trả lời mà gửi lại cũng vô ích: dừng ngay sau một yêu cầu, không ghi gì vào đáp án, và nói
// còn bao nhiêu lô chưa được nhận.
func TestHTTPSender_Stops(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		answer   reply
		rejected *RejectedError // nil = lỗi không thuộc loại này
		want     string
	}{
		{
			name:     "token sai",
			answer:   reply{status: http.StatusUnauthorized, body: `{"type":"urn:siem:problem:unauthenticated","status":401}`},
			rejected: &RejectedError{Status: 401, Type: "urn:siem:problem:unauthenticated"},
		},
		{name: "thân quá lớn", answer: reply{status: http.StatusRequestEntityTooLarge}, rejected: &RejectedError{Status: 413}},
		{name: "chuyển hướng", answer: reply{status: http.StatusMovedPermanently, header: http.Header{"Location": {"http://127.0.0.1:1/x"}}}, rejected: &RejectedError{Status: 301}},
		{name: "202 chưa phải đã bền", answer: reply{status: http.StatusAccepted}, rejected: &RejectedError{Status: 202}},
		{name: "200 của máy chủ khác", answer: reply{status: http.StatusOK, body: "<html>"}, want: "status 200"},
		{name: "200 nhận thiếu dòng", answer: ok(1), want: "does not accept 3 line(s)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				door := &fakeDoor{answer: func(int, int) (reply, error) { return tt.answer, nil }}
				var truth strings.Builder
				st, err := testSender(t, door, nil).Send(t.Context(), &truth, RFC5424{}, attackRecords(3))
				if err == nil || !strings.Contains(err.Error(), "1 batch(es), 3 line(s) not acknowledged") || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("lỗi = %v, muốn nêu 1 lô, 3 dòng và %q", err, tt.want)
				}
				var rejected *RejectedError
				if errors.As(err, &rejected) != (tt.rejected != nil) || tt.rejected != nil && *rejected != *tt.rejected {
					t.Errorf("RejectedError = %+v, muốn %+v", rejected, tt.rejected)
				}
				if n := len(door.requests()); n != 1 || truth.Len() != 0 || st.Total != 0 {
					t.Errorf("yêu cầu = %d, đáp án = %q, dòng = %d; muốn 1, rỗng, 0", n, truth.String(), st.Total)
				}
			})
		})
	}
}

// TestHTTPSender_StopsOn401: nhiều goroutine gửi cùng gặp 401 thì cả lượt chạy dừng ngay, không lần
// nào thử lại (tên theo LLD 03 mục 1.4 của kế hoạch).
func TestHTTPSender_StopsOn401(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(int, int) (reply, error) {
			return reply{status: http.StatusUnauthorized}, nil
		}}
		start := time.Now()
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch, c.Clients = 1, 4 })
		st, err := s.Send(t.Context(), nil, RFC5424{}, attackRecords(50))
		var rejected *RejectedError
		if !errors.As(err, &rejected) || rejected.Status != http.StatusUnauthorized {
			t.Fatalf("lỗi = %v, muốn 401", err)
		}
		if strings.Contains(err.Error(), testToken) {
			t.Error("lỗi chép token ra")
		}
		if n := len(door.requests()); n == 0 || n > 4 || st.Retries != 0 || time.Since(start) != 0 {
			t.Errorf("yêu cầu = %d, thử lại = %d, chờ %v; muốn tối đa 4, 0, 0", n, st.Retries, time.Since(start))
		}
	})
}

// Cửa nhận 503 mãi: đúng 15 phút thì bỏ, lỗi nêu số lô còn lại và mã cuối cùng.
func TestHTTPSender_GivesUpAfter15Minutes(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(int, int) (reply, error) {
			return reply{status: http.StatusServiceUnavailable, header: http.Header{"Retry-After": {"5"}}}, nil
		}}
		start := time.Now()
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch, c.Clients = 2, 2 })
		_, err := s.Send(t.Context(), nil, RFC5424{}, attackRecords(5)) // ba lô: hai đang gửi, một chờ
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("lỗi = %v, muốn hết hạn", err)
		}
		for _, want := range []string{"3 batch(es), 5 line(s) not acknowledged", "status 503"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("lỗi = %q, muốn chứa %q", err, want)
			}
		}
		if waited := time.Since(start); waited != 15*time.Minute {
			t.Errorf("chờ %v, muốn 15m", waited)
		}
	})
}

// Người gọi huỷ ctx giữa lúc đang chờ thử lại: Send trả về ngay, không goroutine nào ở lại
// (synctest báo nếu còn).
func TestHTTPSender_CancelWhileWaiting(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(int, int) (reply, error) {
			return reply{status: http.StatusServiceUnavailable, header: http.Header{"Retry-After": {"60"}}}, nil
		}}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		start := time.Now()
		_, err := testSender(t, door, nil).Send(ctx, nil, RFC5424{}, attackRecords(1))
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 5*time.Second {
			t.Fatalf("lỗi = %v sau %v, muốn bị huỷ sau 5s", err, time.Since(start))
		}
	})
}

// Lô chưa đầy đi sau 200 ms kể từ dòng đầu; lô đầy đi ngay.
func TestHTTPSender_FlushesPartialBatch(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		door := &fakeDoor{answer: func(_, lines int) (reply, error) { return ok(lines), nil }}
		s := testSender(t, door, func(c *HTTPConfig) { c.Batch = 3 })
		in := make(chan Record)
		done := make(chan error, 1)
		go func() {
			_, err := s.Send(t.Context(), nil, RFC5424{}, in)
			done <- err
		}()
		lines := func() (out []int) {
			for _, r := range door.requests() {
				out = append(out, strings.Count(r.body, "\n"))
			}
			return out
		}

		in <- Record{Message: "a"}
		time.Sleep(150 * time.Millisecond)
		in <- Record{Message: "b"} // không kéo dài hạn của lô
		time.Sleep(49 * time.Millisecond)
		synctest.Wait()
		if got := lines(); got != nil {
			t.Fatalf("lúc 199 ms đã gửi %v, muốn chưa gửi gì", got)
		}
		time.Sleep(time.Millisecond)
		synctest.Wait()
		if diff := cmp.Diff([]int{2}, lines()); diff != "" {
			t.Fatalf("lúc 200 ms (-muốn +có):\n%s", diff)
		}

		for range 3 {
			in <- Record{Message: "c"}
		}
		synctest.Wait() // không ngủ: lô đầy phải đi ngay
		if diff := cmp.Diff([]int{2, 3}, lines()); diff != "" {
			t.Fatalf("lô đầy (-muốn +có):\n%s", diff)
		}
		close(in)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// tlsDoor dựng máy chủ HTTPS thật trên loopback và ghi chứng chỉ của nó ra tệp CA.
func tlsDoor(t *testing.T, handler http.HandlerFunc, onConn func(net.Conn, http.ConnState)) (url, caFile string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ConnState = onConn
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // bắt tay hỏng là điều một ca cố ý gây ra
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/ingest", writeCA(t, srv.Certificate())
}

// writeCA ghi cert ra một tệp PEM tạm để dùng làm -ca-file, và trả đường dẫn.
func writeCA(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Gửi 400 lô qua TLS thật bằng 8 goroutine: mọi dòng tới nơi, và kết nối được dùng lại. Bỏ
// MaxIdleConnsPerHost thì ra khoảng 170 kết nối, không đọc hết thân trả lời thì mỗi lô một kết nối. Trần
// là 40 chứ không phải 8: net/http bỏ một kết nối khi goroutine ghi của nó báo xong trễ quá 50 ms, nên máy
// đang bận thì ra 9, 10 mà không có gì sai. Trần 8 kết nối cùng lúc là một trường của Transport, kiểm thẳng.
func TestHTTPSender_ReusesConnections(t *testing.T) {
	t.Parallel()
	var conns, lines atomic.Int64
	url, ca := tlsDoor(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		n := strings.Count(string(body), "\n")
		lines.Add(int64(n))
		_, _ = fmt.Fprintf(w, `{"accepted":%d}`, n)
	}, func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	})
	s := testSender(t, nil, func(c *HTTPConfig) { c.URL, c.CAFile, c.Batch, c.Clients = url, ca, 2, 8 })
	st, err := s.Send(t.Context(), nil, RFC5424{}, attackRecords(800))
	if err != nil {
		t.Fatal(err)
	}
	if st.Total != 800 || lines.Load() != 800 {
		t.Errorf("gửi %d, nhận %d dòng; muốn 800", st.Total, lines.Load())
	}
	if n := conns.Load(); n > 40 {
		t.Errorf("số kết nối = %d cho 400 lô, muốn khoảng 8", n)
	}
	tr, err := newTransport(ca, 8)
	if err != nil {
		t.Fatal(err)
	}
	if tr.MaxConnsPerHost != 8 || tr.MaxIdleConnsPerHost != 8 {
		t.Errorf("trần kết nối = %d, giữ rảnh = %d; muốn 8 và 8", tr.MaxConnsPerHost, tr.MaxIdleConnsPerHost)
	}
}

// Ba lỗi cấu hình mà chờ cũng không hết thì dừng ngay: tin nhầm CA, url https trỏ vào cổng không
// TLS, và 401 trả về mà máy chủ không đọc thân lớn (câu trả lời không được mất thành lỗi ghi).
func TestHTTPSender_StopsOnRealNetwork(t *testing.T) {
	t.Parallel()
	refuse := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusUnauthorized)
	}
	url, ca := tlsDoor(t, refuse, nil)
	plain := httptest.NewServer(http.HandlerFunc(refuse))
	t.Cleanup(plain.Close)

	big := func(n int) <-chan Record {
		ch := make(chan Record, n)
		for range n {
			ch <- Record{Message: strings.Repeat("x", 4000)} // 500 dòng là 2 MB, hơn nhiều bộ đệm socket
		}
		close(ch)
		return ch
	}
	tests := []struct {
		name string
		url  string
		ca   string
		in   <-chan Record
		want string
	}{
		{name: "CA hệ điều hành không biết chứng chỉ", url: url, in: big(1), want: "certificate"},
		{name: "https vào cổng HTTP trơn", url: "https" + strings.TrimPrefix(plain.URL, "http"), ca: ca, in: big(1), want: "HTTP response to HTTPS client"},
		{name: "401 khi thân lớn chưa được đọc", url: url, ca: ca, in: big(500), want: "status 401"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := testSender(t, nil, func(c *HTTPConfig) { c.URL, c.CAFile, c.Batch = tt.url, tt.ca, 500 })
			// Hạn ngắn: nếu lỗi bị coi là tạm thời thì test đỏ vì hết hạn, không treo 15 phút.
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			_, err := s.Send(ctx, nil, RFC5424{}, tt.in)
			if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn dừng ngay với %q", err, tt.want)
			}
		})
	}
}

// Cấu hình sai dừng ở NewHTTPSender, và lỗi về tệp token không chép nội dung tệp.
func TestNewHTTPSender_Config(t *testing.T) {
	t.Parallel()
	good := tokenFile(t, testToken)
	two := tokenFile(t, testToken+"\nsgo_second\n")
	empty := tokenFile(t, "  \n")
	notPEM := tokenFile(t, "không phải PEM")
	base := func() HTTPConfig {
		return HTTPConfig{
			URL: "https://siem.example:8444/ingest", TokenFile: good,
			Batch: 100, Clients: 8, Resend: 1, Timeout: time.Second,
		}
	}
	tests := []struct {
		name string
		edit func(*HTTPConfig)
		want string // rỗng = không lỗi
	}{
		{name: "https đúng", edit: func(*HTTPConfig) {}},
		{name: "http tới localhost", edit: func(c *HTTPConfig) { c.URL = "http://localhost:8444/ingest" }},
		{name: "http tới ::1", edit: func(c *HTTPConfig) { c.URL = "http://[::1]:8444/ingest" }},
		{name: "http ra ngoài máy", edit: func(c *HTTPConfig) { c.URL = "http://10.0.0.5:8444/ingest" }, want: "plain http"},
		{name: "thiếu scheme", edit: func(c *HTTPConfig) { c.URL = "127.0.0.1:8444/ingest" }, want: "parse url"},
		{name: "scheme lạ", edit: func(c *HTTPConfig) { c.URL = "ftp://x/ingest" }, want: "http://"},
		{name: "không có host", edit: func(c *HTTPConfig) { c.URL = "https:///ingest" }, want: "no host"},
		{name: "mật khẩu trong url", edit: func(c *HTTPConfig) { c.URL = "https://u:p@x/ingest" }, want: "user or password"},
		{name: "CA cho http", edit: func(c *HTTPConfig) { c.URL, c.CAFile = "http://127.0.0.1/ingest", notPEM }, want: "https"},
		{name: "CA không phải PEM", edit: func(c *HTTPConfig) { c.CAFile = notPEM }, want: "no PEM certificate"},
		{name: "CA không có", edit: func(c *HTTPConfig) { c.CAFile = good + ".thiếu" }, want: "read CA"},
		{name: "batch 0", edit: func(c *HTTPConfig) { c.Batch = 0 }, want: "batch"},
		{name: "batch quá trần", edit: func(c *HTTPConfig) { c.Batch = 10_001 }, want: "batch"},
		{name: "clients 0", edit: func(c *HTTPConfig) { c.Clients = 0 }, want: "clients"},
		{name: "resend 0", edit: func(c *HTTPConfig) { c.Resend = 0 }, want: "resend"},
		{name: "không gửi lại", edit: func(c *HTTPConfig) { c.NoRetry = true }},
		{name: "không gửi lại mà resend 2", edit: func(c *HTTPConfig) { c.NoRetry, c.Resend = true, 2 }, want: "no-retry"},
		{name: "timeout 0", edit: func(c *HTTPConfig) { c.Timeout = 0 }, want: "timeout"},
		{name: "tệp token không có", edit: func(c *HTTPConfig) { c.TokenFile = good + ".thiếu" }, want: "read token file"},
		{name: "tệp token rỗng", edit: func(c *HTTPConfig) { c.TokenFile = empty }, want: "exactly one token"},
		{name: "tệp hai token", edit: func(c *HTTPConfig) { c.TokenFile = two }, want: "exactly one token"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			tt.edit(&cfg)
			_, err := NewHTTPSender(cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("lỗi = %v, muốn nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn chứa %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "sgo_") {
				t.Errorf("lỗi chép nội dung tệp token: %q", err)
			}
		})
	}
}
