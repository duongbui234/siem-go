package ingest

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
)

// gzipped nén body thành một thân gzip một phần (member), như curl hay collector gửi.
func gzipped(t testing.TB, body []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// encoded là header của một thân nén bằng encoding, thêm mã lô id khi id không rỗng.
func encoded(encoding, id string) http.Header {
	h := http.Header{"Content-Encoding": {encoding}}
	if id != "" {
		h.Set("Idempotency-Key", id)
	}
	return h
}

// bomb dựng một thân gzip bung ra size byte số 0 mà không phải nén size byte: nén một khối member một lần rồi nối
// bản sao. gzip đọc các member nối nhau như một luồng (RFC 1952 mục 2.2), đúng thứ kẻ tấn công cũng làm được. Nén ở
// mức cao nhất (khoảng 1.028 lần), vì ở mức thường 4 GB đã nặng 7,8 MB và bị trần thân chặn trước khi giải.
func bomb(t testing.TB, member, size int) []byte {
	t.Helper()
	var one bytes.Buffer
	zw, err := gzip.NewWriterLevel(&one, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(make([]byte, member)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return bytes.Repeat(one.Bytes(), size/member)
}

// Gửi cùng một lô, nén và không nén, cùng Idempotency-Key: bản ghi giống hệt nhau, nên kho chỉ đếm một bản
// (INV-11). "x-gzip" là tên cũ của cùng một kiểu nén (RFC 9110 mục 8.4.1.3).
func TestGzip_SameRecordsAsPlain_INV11(t *testing.T) {
	t.Parallel()
	body := "một\nhai\n\nba\n"
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	calls := []call{
		{header: keyed("b-1"), body: body},
		{header: encoded("gzip", "b-1"), body: string(gzipped(t, []byte(body)))},
		{header: encoded("GZIP", "b-1"), body: string(gzipped(t, []byte(body))), chunked: true},
		{header: encoded("x-gzip", "b-1"), body: string(gzipped(t, []byte(body)))},
		// Hai member nối nhau là một thân gzip hợp lệ.
		{header: encoded("gzip", "b-1"), body: string(gzipped(t, []byte("một\nhai\n"))) + string(gzipped(t, []byte("\nba\n")))},
	}
	for _, c := range calls {
		expectAccepted(t, d.do(t.Context(), c), `{"batch":"b-1","accepted":3}`)
	}
	recs := d.kafka.sent(t)
	for i, rec := range recs {
		first := recs[i%3]
		if !bytes.Equal(rec.GetEventId(), first.GetEventId()) || !bytes.Equal(rec.GetPayload(), first.GetPayload()) {
			t.Errorf("bản ghi %d của lần gửi %d: %x %q, muốn %x %q", i%3, i/3, rec.GetEventId(), rec.GetPayload(), first.GetEventId(), first.GetPayload())
		}
	}
}

// serve chạy một yêu cầu đã dựng sẵn, để việc dựng nó không lẫn vào số đo cấp phát.
func serve(d *door, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	return w
}

// Gzip hỏng, cụt hay sai CRC là 400 và không bản ghi nào vào Kafka; kiểu nén khác, hay hai tầng nén, là 415.
// Chỗ đã giữ được trả hết, nên bên gửi gửi rác không làm cạn ngân sách (T-23, INV-10).
func TestGzip_RefusedBodies_T23(t *testing.T) {
	t.Parallel()
	good := string(gzipped(t, []byte(strings.Repeat("Failed password for root\n", 100))))
	badCRC := []byte(good)
	badCRC[len(badCRC)-6] ^= 0xff
	tests := []struct {
		name     string
		encoding []string
		body     string
		code     int
		kind     string
	}{
		{name: "cụt giữa luồng", encoding: []string{"gzip"}, body: good[:len(good)/2], code: 400, kind: "unreadable-body"},
		{name: "cụt mất phần đuôi CRC", encoding: []string{"gzip"}, body: good[:len(good)-4], code: 400, kind: "unreadable-body"},
		{name: "sai CRC", encoding: []string{"gzip"}, body: string(badCRC), code: 400, kind: "unreadable-body"},
		{name: "không phải gzip", encoding: []string{"gzip"}, body: "Failed password for root\n", code: 400, kind: "unreadable-body"},
		{name: "rác sau member", encoding: []string{"gzip"}, body: good + "rác", code: 400, kind: "unreadable-body"},
		{name: "thân nén rỗng", encoding: []string{"gzip"}, code: 400, kind: "empty-body"},
		{name: "giải ra rỗng", encoding: []string{"gzip"}, body: string(gzipped(t, nil)), code: 400, kind: "empty-body"},
		{name: "deflate", encoding: []string{"deflate"}, body: good, code: 415, kind: "unsupported-encoding"},
		{name: "brotli", encoding: []string{"br"}, body: good, code: 415, kind: "unsupported-encoding"},
		{name: "zstd", encoding: []string{"zstd"}, body: good, code: 415, kind: "unsupported-encoding"},
		{name: "hai tầng trong một header", encoding: []string{"gzip, gzip"}, body: good, code: 415, kind: "unsupported-encoding"},
		{name: "hai header", encoding: []string{"gzip", "gzip"}, body: good, code: 415, kind: "unsupported-encoding"},
		{name: "identity rồi gzip", encoding: []string{"identity", "gzip"}, body: good, code: 415, kind: "unsupported-encoding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			w := d.do(t.Context(), call{header: http.Header{"Content-Encoding": tt.encoding}, body: tt.body})
			expectProblem(t, w, tt.code, tt.kind)
			if n := len(d.kafka.sent(t)); n != 0 {
				t.Errorf("%d bản ghi được giao dù lô bị từ chối", n)
			}
			if held := d.pub.Held(); held != 0 {
				t.Errorf("còn giữ %d byte sau khi trả lời", held)
			}
		})
	}
}

// Thân nén cũng bị trần 4 MiB như thân thường, và thân sau giải nén cũng 4 MiB (T-23): đúng trần thì nhận, quá một
// byte thì 413, và không bản ghi nào vào Kafka.
func TestGzip_Limits_T23(t *testing.T) {
	t.Parallel()
	full := strings.Repeat(strings.Repeat("a", 1023)+"\n", maxBodyBytes/1024) // đúng 4 MiB, 4096 dòng
	tests := []struct {
		name string
		body []byte
		code int
		kind string
	}{
		{name: "giải ra đúng 4 MiB", body: gzipped(t, []byte(full)), code: http.StatusOK},
		{name: "giải ra quá 4 MiB một byte", body: gzipped(t, []byte(full+"a")), code: 413, kind: "body-too-large"},
		{name: "thân nén quá 4 MiB", body: make([]byte, maxBodyBytes+1), code: 413, kind: "body-too-large"},
		{name: "giải ra quá 10.000 dòng", body: gzipped(t, []byte(strings.Repeat("a\n", maxRecordsPerBatch+1))), code: 413, kind: "too-many-records"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			w := d.do(t.Context(), call{header: encoded("gzip", "b-1"), body: string(tt.body)})
			if tt.code == http.StatusOK {
				expectAccepted(t, w, `{"batch":"b-1","accepted":4096}`)
			} else {
				expectProblem(t, w, tt.code, tt.kind)
				if n := len(d.kafka.sent(t)); n != 0 {
					t.Errorf("%d bản ghi được giao dù lô bị từ chối", n)
				}
			}
			if held := d.pub.Held(); held != 0 {
				t.Errorf("còn giữ %d byte sau khi trả lời", held)
			}
		})
	}
}

// Bom gzip: vài MB đầu vào bung ra 4 GB. Cửa phải dừng ở 4 MiB + 1 byte, trả 413, và không cấp phát quá vài chục
// MiB trên đường đi (T-23). Số đo là tổng byte đã cấp phát trong lúc xử lý một yêu cầu: chạy giải nén hết thì số
// này hàng GB. Bài không chạy song song để không tính nhầm cấp phát của bài khác.
func TestGzip_Bomb_T23(t *testing.T) {
	const size = 4_000_000_000 // 4 GB
	tests := []struct {
		name string
		body []byte
	}{
		{name: "4 GB trong nhiều member", body: bomb(t, 4_000_000, size)},
		{name: "64 MiB trong một member", body: gzipped(t, make([]byte, 64<<20))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if len(tt.body) > maxBodyBytes {
				t.Fatalf("thân nén %d byte, quá trần thân: bài không còn thử bom", len(tt.body))
			}
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			req := call{header: encoded("gzip", "bom"), body: string(tt.body)}.request(t.Context())
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			w := serve(d, req)
			runtime.ReadMemStats(&after)
			expectProblem(t, w, http.StatusRequestEntityTooLarge, "body-too-large")
			// Thân nén đã nằm trong req từ trước; phần cấp thêm là thân giải nén (4 MiB, có lúc gấp đôi khi nới) và lặt vặt.
			if grew := after.TotalAlloc - before.TotalAlloc; grew > 32<<20 {
				t.Errorf("cấp phát %s MiB để từ chối một quả bom, muốn dưới 32", strconv.FormatUint(grew>>20, 10))
			}
			if n := len(d.kafka.sent(t)); n != 0 {
				t.Errorf("%d bản ghi được giao", n)
			}
		})
	}
}

// Trần chung 64 MiB cho tối đa 16 lô cùng giải nén: mỗi lô giữ 4 MiB CỘNG thân nén đã đọc, nên thực tế 15 lô vào
// được, lô thứ 16 và 17 nhận 503 kèm Retry-After. Giải xong thì phần thừa được trả NGAY: mười lăm lô còn đang chờ
// Kafka mà một lô nén mới vẫn vào được. Mỗi lô là một nguồn riêng để không chạm trần 8 MiB của nguồn.
func TestGzip_SeventeenthWaits_INV10(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		held17 := make(chan struct{})
		release := sync.OnceFunc(func() { close(held17) })
		var inflating atomic.Int32
		d.inflating = func() {
			inflating.Add(1)
			<-held17
		}
		// Bài đỏ giữa chừng thì vẫn phải thả mọi goroutine và trả lời Kafka, nếu không synctest panic "deadlock" và
		// che mất thông báo của chính bài.
		defer func() {
			release()
			synctest.Wait()
			d.kafka.drain()
		}()
		body := string(gzipped(t, []byte("một dòng\n")))
		post := func(i int) <-chan *httptest.ResponseRecorder {
			token := "sgo_nguon-" + strconv.Itoa(i)
			d.dir.set(token, "src-"+strconv.Itoa(i), identity.Known)
			return d.start(t.Context(), call{auth: []string{"Bearer " + token}, header: encoded("gzip", "b"), body: body})
		}
		var held []<-chan *httptest.ResponseRecorder
		refused := 0
		for i := range 17 {
			done := post(i)
			synctest.Wait()
			select {
			case w := <-done:
				expectProblem(t, w, http.StatusServiceUnavailable, "unavailable")
				refused++
			default:
				held = append(held, done)
			}
		}
		if len(held) != 15 || refused != 2 || inflating.Load() != 15 {
			t.Fatalf("%d lô đang giải nén, %d bị từ chối; muốn 15 và 2", inflating.Load(), refused)
		}
		release()
		synctest.Wait()
		if n := len(d.kafka.sent(t)); n != 15 {
			t.Fatalf("%d bản ghi đã giao, muốn 15", n)
		}
		// Mỗi lô chỉ còn giữ cỡ thật của nó, nên còn chỗ cho một lần giải nén nữa.
		if got := d.pub.Held(); got > 1<<20 {
			t.Errorf("giải xong vẫn giữ %d byte", got)
		}
		late := post(17)
		synctest.Wait()
		d.kafka.answer(t, 16, nil)
		for _, done := range append(held, late) {
			if w := <-done; w.Code != http.StatusOK {
				t.Errorf("trả lời %d %s, muốn 200", w.Code, w.Body.String())
			}
		}
	})
}

// Thân sau giải nén giữ 4 MiB của ngân sách TRƯỚC khi giải: chỗ còn lại đúng 4 MiB cộng thân nén thì nhận, thiếu một
// byte thì 503; phần của nguồn đầy thì 429, như lô không nén (ADR-0029, INV-10).
func TestGzip_ReservesBeforeInflating_INV10(t *testing.T) {
	t.Parallel()
	body := gzipped(t, []byte("một dòng\n"))
	n := int64(len(body))
	tests := []struct {
		name string
		// hog là chỗ đã bị lô khác giữ: của source, số byte.
		source string
		hog    int64
		code   int
		kind   string
	}{
		{name: "vừa đủ chỗ của tiến trình", source: "web-01", hog: publish.DefaultTotalQueueBytes - maxBodyBytes - n, code: http.StatusOK},
		{name: "tiến trình thiếu một byte", source: "web-01", hog: publish.DefaultTotalQueueBytes - maxBodyBytes - n + 1, code: 503, kind: "unavailable"},
		{name: "phần của nguồn đầy", source: "bastion", hog: publish.DefaultSourceQueueBytes - maxBodyBytes - n + 1, code: 429, kind: "source-busy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			hog, err := d.pub.Admit(tt.source, tt.hog)
			if err != nil {
				t.Fatal(err)
			}
			defer hog.Close()
			w := d.do(t.Context(), call{header: encoded("gzip", "b-1"), body: string(body)})
			if tt.code == http.StatusOK {
				expectAccepted(t, w, `{"batch":"b-1","accepted":1}`)
			} else {
				expectProblem(t, w, tt.code, tt.kind)
			}
			if held := d.pub.Held(); held != tt.hog {
				t.Errorf("còn giữ %d byte sau khi trả lời, muốn đúng %d của lô kia", held, tt.hog)
			}
		})
	}
}

// FuzzInflate: với mọi chuỗi byte, giải nén không panic, không trả quá 4 MiB, và khi nhận thì ra đúng thứ
// compress/gzip ra.
func FuzzInflate(f *testing.F) {
	for _, s := range [][]byte{gzipped(f, []byte("một\nhai\n")), gzipped(f, nil), []byte("\x1f\x8b"), []byte("chữ thường"), bomb(f, 1<<20, 5<<20)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := inflate(body)
		if len(got) > maxBodyBytes {
			t.Fatalf("giải ra %d byte", len(got))
		}
		if err != nil {
			return
		}
		zr, zerr := gzip.NewReader(bytes.NewReader(body))
		if zerr != nil {
			t.Fatalf("nhận một thân compress/gzip từ chối: %v", zerr)
		}
		want, zerr := io.ReadAll(io.LimitReader(zr, maxBodyBytes+1))
		if zerr != nil || !bytes.Equal(got, want) {
			t.Fatalf("giải ra %d byte, compress/gzip ra %d byte, lỗi %v", len(got), len(want), zerr)
		}
	})
}
