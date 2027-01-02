package ingest

import (
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/ingest/quota"
)

// fullBucket là số byte của một thùng đầy ở hạn mức có sẵn: 10 giây.
const fullBucket = 10 * DefaultByteLimit

// overQuota gửi c khi nguồn bastion đang nợ owed byte, với một thân mà ai đọc thì bài hỏng, rồi kiểm phần chung của mọi
// giao thức: 429, Retry-After đúng retry giây, không giữ chỗ, không giao gì, không ghi log trên DEBUG, và một lần chạm
// được đếm. Sau retry giây thì cùng yêu cầu với thân thật phải được nhận. Chạy trong bong bóng synctest.
func overQuota(t *testing.T, c call, owed, retry int) *httptest.ResponseRecorder {
	t.Helper()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	d.quota.Take("bastion", quota.HTTP, fullBucket+owed)

	r := c.request(t.Context())
	r.Body, r.ContentLength = io.NopCloser(untouched{t}), 5000
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("mã %d %s, muốn 429", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != strconv.Itoa(retry) {
		t.Errorf("Retry-After = %q, muốn %d", got, retry)
	}
	if n := len(d.kafka.sent(t)); n != 0 || d.pub.Held() != 0 {
		t.Errorf("giao %d bản ghi, còn giữ %d byte; muốn 0 và 0", n, d.pub.Held())
	}
	if strings.Contains(d.logs.String(), `"level":"INFO"`) {
		t.Errorf("một lần chạm hạn mức ghi log trên DEBUG:\n%s", d.logs.String())
	}
	if n := counter(t, d.reg, "siem_ingest_http_requests_total"); n != 1 {
		t.Errorf("siem_ingest_http_requests_total = %v, muốn 1", n)
	}
	if diff := cmp.Diff([]QuotaHit{{Source: "bastion", Door: "http", Hits: 1}}, d.hits.take()); diff != "" {
		t.Errorf("lần chạm (-muốn +nhận):\n%s", diff)
	}
	time.Sleep(time.Duration(retry) * time.Second)
	if w := d.do(t.Context(), c); w.Code != http.StatusOK {
		t.Errorf("gửi lại sau đúng Retry-After: %d %s, muốn 200", w.Code, w.Body.String())
	}
	return w
}

// TestIngest_OverQuota429: /ingest trả problem+json có type riêng. Nợ 5 MB ở 2 MB/giây là 2,5 giây, làm tròn lên 3.
func TestIngest_OverQuota429(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		w := overQuota(t, call{header: keyed("b-1"), body: "a"}, 5_000_000, 3)
		if kind := problemType(t, w); kind != "over-quota" {
			t.Errorf("type = %q, muốn over-quota", kind)
		}
		if !strings.Contains(w.Body.String(), `"title":"Too Many Requests"`) || !strings.Contains(w.Body.String(), "was not read") {
			t.Errorf("thân = %s", w.Body.String())
		}
	})
}

// TestHEC_OverQuota429: HEC trả 429 với mã 9 của Splunk, mã "máy đang bận", để bên gửi coi là gửi lại được.
func TestHEC_OverQuota429(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"/services/collector/event", "/services/collector/raw"} {
		synctest.Test(t, func(t *testing.T) {
			w := overQuota(t, hecCall(path, `{"event":"x"}`), 1, 1)
			if got := expectHEC(t, w, http.StatusTooManyRequests, 9); got.Text != "Source is over its quota" {
				t.Errorf("text = %q", got.Text)
			}
		})
	}
}

// TestOTLP_OverQuota429: OTLP trả google.rpc.Status mã 8 cùng kiểu nội dung với yêu cầu.
func TestOTLP_OverQuota429(t *testing.T) {
	t.Parallel()
	for _, contentType := range []string{typeProtobuf, typeJSON} {
		synctest.Test(t, func(t *testing.T) {
			c := otlpCall(contentType, sampleJSON)
			if contentType == typeProtobuf {
				c.body = wire(t, sample(t))
			}
			w := overQuota(t, c, 1_900_000, 1)
			if code, _ := expectOTLP(t, w, contentType, http.StatusTooManyRequests); code != 8 {
				t.Errorf("mã gRPC %d, muốn 8", code)
			}
		})
	}
}

// TestIngest_OverQuotaRetryCapped: nợ nửa giờ vẫn chỉ bảo người gửi chờ một phút, vì hạn mức có thể được nâng trong lúc
// đó; và hạn mức vừa nâng thì có tác dụng ở lần gửi kế.
func TestIngest_OverQuotaRetryCapped(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		d.kafka.auto = true
		d.quota.Take("bastion", quota.HTTP, fullBucket+1800*DefaultByteLimit)
		w := d.do(t.Context(), call{body: "a"})
		if got := w.Header().Get("Retry-After"); w.Code != http.StatusTooManyRequests || got != "60" {
			t.Errorf("mã %d, Retry-After %q; muốn 429 và 60", w.Code, got)
		}
		d.limit.Store(1_000_000_000)
		if w := d.do(t.Context(), call{body: "a"}); w.Code != http.StatusTooManyRequests {
			t.Errorf("món nợ cũ biến mất khi nâng hạn mức: %d", w.Code) // trả nhanh hơn, không xoá
		}
		time.Sleep(4 * time.Second) // 3,6 GB ở 1 GB/giây
		if w := d.do(t.Context(), call{body: "a"}); w.Code != http.StatusOK {
			t.Errorf("4 giây sau khi nâng: %d, muốn 200", w.Code)
		}
	})
}

// spent trả số byte đã bị lấy khỏi thùng đầy của bastion. Gọi một lần mỗi cửa, khi đồng hồ giả chưa đi: nó vét cạn thùng
// rồi đọc món nợ.
func spent(d *door) int {
	d.quota.Take("bastion", quota.HTTP, fullBucket)
	return int(math.Round(d.quota.Check("bastion", quota.HTTP).Seconds() * DefaultByteLimit))
}

// TestIngest_ChargesUnpackedBytes_T23: hạn mức tính trên byte SAU giải nén, và thân bị từ chối vì quá to sau giải nén
// vẫn tốn cả trần 4 MiB, nên gửi bom nén không rẻ hơn gửi log thật. Từ chối trước khi đọc thân thì không tốn gì.
func TestIngest_ChargesUnpackedBytes_T23(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a dong log\n", 1000)
	corrupt := string(gzipped(t, []byte(text)))
	corrupt = corrupt[:len(corrupt)-1]
	tests := []struct {
		name string
		call call
		code int
		want int
	}{
		{"thân thường", call{body: text}, http.StatusOK, len(text)},
		{"thân nén", call{body: string(gzipped(t, []byte(text))), header: encoded("gzip", "")}, http.StatusOK, len(text)},
		{"bom nén", call{body: string(bomb(t, 1<<20, 5<<20)), header: encoded("gzip", "")}, http.StatusRequestEntityTooLarge, maxBodyBytes},
		{"gzip cụt", call{body: corrupt, header: encoded("gzip", "")}, http.StatusBadRequest, len(corrupt)},
		{"không khai độ dài, quá to", call{body: strings.Repeat("a", maxBodyBytes+1), chunked: true}, http.StatusRequestEntityTooLarge, maxBodyBytes},
		{"khai độ dài quá to", call{body: strings.Repeat("a", maxBodyBytes+1)}, http.StatusRequestEntityTooLarge, 0},
		{"mảng JSON hỏng vẫn tính", call{body: "[1,2", header: http.Header{"Content-Type": {"application/json"}}}, http.StatusBadRequest, 4},
		{"token lạ", call{body: text, auth: []string{"Bearer sgo_la"}}, http.StatusUnauthorized, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, publish.Limits{})
				d.kafka.auto = true
				if w := d.do(t.Context(), tt.call); w.Code != tt.code {
					t.Fatalf("mã %d %s, muốn %d", w.Code, w.Body.String(), tt.code)
				}
				if got := spent(d); got != tt.want {
					t.Errorf("trừ %d byte, muốn %d", got, tt.want)
				}
			})
		})
	}
}

// TestIngest_UnavailableRefundsQuota: siem-go không nhận được thì trả lại đúng số đã trừ, ở cả ba giao thức và cả khi
// HTTP gọi nó là 429 "nguồn đang giữ quá nhiều". Client bỏ đi giữa chừng thì không: lô đã giao cho Kafka.
func TestIngest_UnavailableRefundsQuota(t *testing.T) {
	t.Parallel()
	lines := strings.Repeat("a dong log\n", 100)
	tests := []struct {
		name  string
		call  call
		limit publish.Limits
		setup func(d *door)
		want  int
	}{
		{name: "Kafka từ chối, /ingest", call: call{body: lines}, setup: func(d *door) { d.kafka.reject = errRejected }},
		{name: "Kafka từ chối, HEC", call: hecCall("/services/collector/event", `{"event":"x"}`), setup: func(d *door) { d.kafka.reject = errRejected }},
		{name: "Kafka từ chối, OTLP", call: otlpCall(typeJSON, sampleJSON), setup: func(d *door) { d.kafka.reject = errRejected }},
		// Thân lọt phần của nguồn mà phong bì của 100 dòng thì không.
		{name: "nguồn đang giữ quá nhiều", call: call{body: lines}, limit: publish.Limits{PerSource: 2000}, setup: func(*door) {}},
		{name: "hàng đợi đóng thì chưa trừ", call: call{body: lines}, setup: func(d *door) { d.queue.set("full") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, tt.limit)
				tt.setup(d)
				w := d.do(t.Context(), tt.call)
				if w.Code != http.StatusServiceUnavailable && w.Code != http.StatusTooManyRequests {
					t.Fatalf("mã %d %s, muốn 503 hay 429", w.Code, w.Body.String())
				}
				if n := len(d.hits.take()); n != 0 {
					t.Errorf("%d lần chạm hạn mức, muốn 0: nguồn không gửi quá", n)
				}
				if got := spent(d); got != 0 {
					t.Errorf("còn bị trừ %d byte sau %d", got, w.Code)
				}
			})
		})
	}

	t.Run("client bỏ đi khi Kafka chưa trả lời thì không trả lại", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			d := newDoor(t, publish.Limits{})
			defer d.kafka.drain()
			ctx, leave := context.WithCancel(t.Context())
			done := d.start(ctx, call{body: lines})
			synctest.Wait()
			leave()
			<-done
			if got := spent(d); got != len(lines) {
				t.Errorf("trừ %d byte, muốn %d: lô đã vào Kafka", got, len(lines))
			}
		})
	})
}

// TestQuotaHits cộng theo (nguồn, cửa), lấy ra thì đếm lại, và phần trả lại cộng với phần mới mà không làm metric đếm
// hai lần.
func TestQuotaHits(t *testing.T) {
	t.Parallel()
	q := newQuotaHits()
	q.add("web-01", hitHTTP, 1, 0)
	q.add("fw-1", hitUDP, 1, 1)
	q.add("fw-1", hitUDP, 1, 1)
	q.add("fw-1", hitSyslog, 1, 0)
	first := q.take()
	want := []QuotaHit{
		{Source: "fw-1", Door: "syslog", Hits: 1}, {Source: "fw-1", Door: "udp", Hits: 2, Dropped: 2}, {Source: "web-01", Door: "http", Hits: 1},
	}
	if diff := cmp.Diff(want, first); diff != "" {
		t.Errorf("lấy lần đầu (-muốn +nhận):\n%s", diff)
	}
	if again := q.take(); again != nil {
		t.Errorf("lấy lần hai = %v, muốn không còn gì", again)
	}
	q.add("fw-1", hitUDP, 1, 1)
	q.merge(first)
	want[1].Hits, want[1].Dropped = 3, 3
	if diff := cmp.Diff(want, q.take()); diff != "" {
		t.Errorf("sau khi trả lại (-muốn +nhận):\n%s", diff)
	}
	if got := counterValue(q.limited.WithLabelValues("fw-1", hitUDP)); got != 3 {
		t.Errorf("metric = %v, muốn 3: phần trả lại đã được đếm rồi", got)
	}
}
