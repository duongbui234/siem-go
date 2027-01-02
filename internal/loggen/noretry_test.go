package loggen

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// countingDoor là cửa nhận trên socket thật, đếm số yêu cầu **máy chủ thấy** cho mỗi mã lô. Đếm ở phía nhận là cách duy
// nhất thấy được lần gửi lại mà http.Transport tự làm: phía gửi không hề biết nó đã xảy ra.
type countingDoor struct {
	// answer trả lời yêu cầu thứ n (đếm từ 0), sau khi thân có lines dòng đã được đọc hết.
	answer func(w http.ResponseWriter, n, lines int)

	mu   sync.Mutex
	keys []string // mã lô của từng yêu cầu, theo thứ tự tới
}

// ServeHTTP đọc hết thân, ghi lại mã lô, rồi để answer quyết định trả gì.
func (d *countingDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	d.mu.Lock()
	n := len(d.keys)
	d.keys = append(d.keys, r.Header.Get("Idempotency-Key"))
	d.mu.Unlock()
	d.answer(w, n, bytes.Count(body, []byte("\n")))
}

// perBatch trả số yêu cầu máy chủ đã thấy cho mỗi mã lô.
func (d *countingDoor) perBatch() map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := map[string]int{}
	for _, k := range d.keys {
		out[k]++
	}
	return out
}

// accept trả 200 nhận đủ lines dòng.
func accept(w http.ResponseWriter, lines int) { _, _ = fmt.Fprintf(w, `{"accepted":%d}`, lines) }

// hangUp cắt kết nối đang phục vụ w mà không trả lời byte nào, như một máy chủ bị giết giữa chừng.
func hangUp(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		panic(http.ErrAbortHandler) // HTTP/2 không cho Hijack; panic này cắt riêng luồng của yêu cầu
	}
	_ = conn.Close()
}

// TestHTTPSender_NoRetry đi qua từng loại lỗi trên mạng thật. Ba lô, mỗi lô một dòng, một goroutine gửi: lô đầu và lô
// cuối được nhận, lô giữa gặp lỗi (trừ hai ca chưa nối được, nơi không lô nào tới). Ca nào cũng phải đủ bốn điều: lỗi vào
// đúng loại, lượt chạy đi tiếp tới lô cuối, máy chủ thấy đúng một yêu cầu cho mỗi lô, và sổ chỉ có lô đã nhận 200.
func TestHTTPSender_NoRetry(t *testing.T) {
	t.Parallel()
	status := func(code int) func(http.ResponseWriter, int) {
		return func(w http.ResponseWriter, _ int) { w.WriteHeader(code) }
	}
	tests := []struct {
		name string
		// timeout là hạn một yêu cầu; 0 là 10 giây.
		timeout time.Duration
		bad     func(w http.ResponseWriter, lines int) // trả lời của lô giữa
		kind    string
	}{
		{name: "máy chủ cắt kết nối dùng lại", kind: failBroken, bad: func(w http.ResponseWriter, _ int) { hangUp(w) }},
		{name: "đứt giữa câu trả lời 200", kind: failBroken, bad: func(w http.ResponseWriter, _ int) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, `{"accep`)
		}},
		{name: "quá hạn", kind: failTimeout, timeout: time.Second, bad: func(http.ResponseWriter, int) { time.Sleep(3 * time.Second / 2) }},
		{name: "503", kind: fail5xx, bad: func(w http.ResponseWriter, _ int) {
			w.Header().Set("Retry-After", "60") // không được chờ: chờ thì cả bài quá hạn
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		{name: "502 của máy cân bằng tải", kind: fail5xx, bad: status(http.StatusBadGateway)},
		{name: "429", kind: fail429, bad: status(http.StatusTooManyRequests)},
		{name: "401 không dừng lượt chạy", kind: fail4xx, bad: status(http.StatusUnauthorized)},
		{name: "202 chưa phải đã bền", kind: failBadReply, bad: status(http.StatusAccepted)},
		{name: "200 nhận thiếu dòng", kind: failBadReply, bad: func(w http.ResponseWriter, lines int) { accept(w, lines-1) }},
	}
	for _, proto := range []string{"h1", "h2"} {
		for _, tt := range tests {
			t.Run(proto+"/"+tt.name, func(t *testing.T) {
				t.Parallel()
				door := &countingDoor{}
				door.answer = func(w http.ResponseWriter, n, lines int) {
					if n == 1 {
						tt.bad(w, lines)
						return
					}
					accept(w, lines)
				}
				url, ca := realDoor(t, door, proto == "h2")
				st, entries := sendNoRetry(t, url, ca, tt.timeout)
				if st.Requests != 3 || st.Retries != 0 || st.Failed != 1 || st.Batches != 2 {
					t.Errorf("yêu cầu=%d thử lại=%d lỗi=%d lô nhận=%d; muốn 3, 0, 1, 2", st.Requests, st.Retries, st.Failed, st.Batches)
				}
				if diff := cmp.Diff(map[string]int{tt.kind: 1}, st.FailedBy); diff != "" {
					t.Errorf("loại lỗi (-muốn +có):\n%s", diff)
				}
				seen := door.perBatch()
				if len(seen) != 3 {
					t.Errorf("máy chủ thấy %d mã lô, muốn 3: %v", len(seen), seen)
				}
				for key, n := range seen {
					if n != 1 {
						t.Errorf("máy chủ thấy lô %s %d lần, muốn đúng 1", key, n)
					}
				}
				if entries != 2 {
					t.Errorf("sổ có %d lô, muốn 2 lô đã nhận 200", entries)
				}
			})
		}
	}
}

// TestHTTPSender_NoRetryCannotConnect: cổng không ai nghe và chứng chỉ không kiểm được đều là "connect", và không dừng
// lượt chạy. Ca CA sai quan trọng vì bắt tay TCP đã xong: xếp nó vào "broken" thì người đọc đi tìm máy chủ bị chết.
func TestHTTPSender_NoRetryCannotConnect(t *testing.T) {
	t.Parallel()
	door := &countingDoor{answer: func(w http.ResponseWriter, _, lines int) { accept(w, lines) }}
	url, _ := realDoor(t, door, false)
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // mở để lấy một cổng chắc chắn không ai nghe
	if err != nil {
		t.Fatal(err)
	}
	closed := "http://" + l.Addr().String() + "/ingest"
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"cổng đóng": closed, "CA lạ": url} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, entries := sendNoRetry(t, target, "", 0)
			if diff := cmp.Diff(map[string]int{failConnect: 3}, st.FailedBy); diff != "" || st.Failed != 3 || entries != 0 {
				t.Errorf("lỗi=%d, sổ=%d lô; muốn 3 và 0; loại (-muốn +có):\n%s", st.Failed, entries, diff)
			}
		})
	}
}

// TestTransport_ResendsBehindCaller giữ lý do tồn tại của onlyOnce: cùng cửa nhận cắt kết nối ở yêu cầu thứ hai, một
// http.Client bình thường nhận 200 và không thấy lỗi nào, còn máy chủ thấy lô đó hai lần. Bài này đỏ nghĩa là Go đã đổi
// hành vi, và onlyOnce cần được xem lại.
func TestTransport_ResendsBehindCaller(t *testing.T) {
	t.Parallel()
	door := &countingDoor{answer: func(w http.ResponseWriter, n, lines int) {
		if n == 1 {
			hangUp(w)
			return
		}
		accept(w, lines)
	}}
	srv := httptest.NewServer(door)
	t.Cleanup(srv.Close)
	for _, key := range []string{"lo-1", "lo-2"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, bytes.NewReader([]byte("x\n")))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Idempotency-Key", key)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: lỗi = %v, muốn 200 vì Transport đã tự gửi lại", key, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if diff := cmp.Diff(map[string]int{"lo-1": 1, "lo-2": 2}, door.perBatch()); diff != "" {
		t.Errorf("số yêu cầu máy chủ thấy (-muốn +có):\n%s", diff)
	}
}

// TestHTTPSender_NoRetryCancelled: người chạy dừng giữa lúc một lô đang bay thì lô đó không phải một yêu cầu lỗi; Send
// trả nguyên nhân huỷ và nêu số lô chưa được nhận, như chế độ thường.
func TestHTTPSender_NoRetryCancelled(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		door := &fakeDoor{answer: func(int, int) (reply, error) {
			cancel()
			return reply{}, context.Canceled
		}}
		s := testSender(t, door, func(c *HTTPConfig) { c.NoRetry = true })
		st, err := s.Send(ctx, nil, RFC5424{}, attackRecords(1))
		if !errors.Is(err, context.Canceled) || st.Failed != 0 || st.Requests != 1 {
			t.Errorf("lỗi = %v, failed = %d, yêu cầu = %d; muốn bị huỷ, 0, 1", err, st.Failed, st.Requests)
		}
	})
}

// realDoor chạy door sau TLS trên loopback, có hay không có HTTP/2, và trả địa chỉ cùng tệp CA.
func realDoor(t *testing.T, door http.Handler, h2 bool) (url, caFile string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(door)
	srv.EnableHTTP2 = h2
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // bắt tay hỏng và cắt ngang là điều bài này cố ý gây ra
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/ingest", writeCA(t, srv.Certificate())
}

// sendNoRetry gửi ba lô một dòng tới url ở chế độ NoRetry, hạn mỗi yêu cầu là timeout (0 là 10 giây, đủ dài để máy
// bận không biến ca khác thành "timeout"), và trả số đếm cùng số lô trong sổ.
// Send phải trả nil: yêu cầu lỗi nằm ở số đếm, không phải ở lỗi.
func sendNoRetry(t *testing.T, url, caFile string, timeout time.Duration) (st HTTPStats, entries int) {
	t.Helper()
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	var steps []string
	ledger := &spyLedger{steps: &steps}
	s := testSender(t, nil, func(c *HTTPConfig) {
		c.URL, c.CAFile, c.Batch, c.NoRetry, c.Timeout, c.Ledger = url, caFile, 1, true, timeout, ledger
	})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	st, err := s.Send(ctx, nil, RFC5424{}, attackRecords(3))
	if err != nil {
		t.Fatalf("Send() = %v, muốn nil", err)
	}
	return st, strings.Count(ledger.String(), "\n")
}
