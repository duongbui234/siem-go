package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/ingest/quota"
)

// errRejected là lỗi vĩnh viễn mà Kafka giả trả cho một bản ghi.
var errRejected = errors.New("record rejected")

// heldKafka đứng thay producer cho cửa HTTP: giữ bản ghi chưa trả lời tới khi bài gọi answer, hoặc
// trả lời ngay khi auto. Dùng chung giữa các goroutine được.
type heldKafka struct {
	mu      sync.Mutex
	records []*kgo.Record
	pending []func(error)
	auto    bool
	// reject khác nil thì mọi bản ghi bị từ chối ngay với lỗi này.
	reject error
}

// Produce thoả publish.Sender; cửa HTTP không gọi nó.
func (k *heldKafka) Produce(_ context.Context, rec *kgo.Record, done func(*kgo.Record, error)) {
	k.TryProduce(rec, done)
}

// TryProduce ghi lại bản ghi rồi giữ, xác nhận hay từ chối tuỳ cách bài đặt.
func (k *heldKafka) TryProduce(rec *kgo.Record, done func(*kgo.Record, error)) {
	k.mu.Lock()
	reject, auto := k.reject, k.auto
	if reject == nil {
		k.records = append(k.records, rec)
		if !auto {
			k.pending = append(k.pending, func(err error) { done(rec, err) })
		}
	}
	k.mu.Unlock()
	switch {
	case reject != nil:
		done(rec, reject)
	case auto:
		done(rec, nil)
	}
}

// answer trả err cho n bản ghi đang chờ cũ nhất; nil là Kafka xác nhận.
func (k *heldKafka) answer(t *testing.T, n int, err error) {
	t.Helper()
	k.mu.Lock()
	if n > len(k.pending) {
		k.mu.Unlock()
		t.Fatalf("chỉ có %d bản đang chờ, muốn trả lời %d", len(k.pending), n)
	}
	take := k.pending[:n]
	k.pending = k.pending[n:]
	k.mu.Unlock()
	for _, done := range take {
		done(err)
	}
}

// drain xác nhận mọi bản ghi còn chờ, để bài đỏ giữa chừng không bỏ lại handler đang đợi Kafka.
func (k *heldKafka) drain() { k.drainWith(nil) }

// drainWith trả err cho mọi bản ghi còn chờ.
func (k *heldKafka) drainWith(err error) {
	k.mu.Lock()
	take := k.pending
	k.pending = nil
	k.mu.Unlock()
	for _, done := range take {
		done(err)
	}
}

// sent trả mọi bản ghi đã giao, đã giải mã.
func (k *heldKafka) sent(t *testing.T) []*ingestv1.RawRecord {
	t.Helper()
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]*ingestv1.RawRecord, len(k.records))
	for i, r := range k.records {
		out[i] = &ingestv1.RawRecord{}
		if err := proto.Unmarshal(r.Value, out[i]); err != nil {
			t.Fatalf("giải mã bản ghi đã gửi: %v", err)
		}
	}
	return out
}

// tokenDirectory trả lời theo token; token không khai là Unknown. Đổi được giữa bài.
type tokenDirectory struct {
	mu      sync.Mutex
	answers map[[32]byte]tokenAnswer
	// unloaded: chưa có bảng nguồn nào, như lúc mới bật khi PostgreSQL không tới được.
	unloaded bool
}

// unload làm như chưa từng đọc được bảng nguồn.
func (d *tokenDirectory) unload() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.unloaded = true
}

// Loaded thoả identity.Directory.
func (d *tokenDirectory) Loaded() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.unloaded
}

// tokenAnswer là câu trả lời cho một token.
type tokenAnswer struct {
	source  string
	verdict identity.Verdict
}

// set đặt câu trả lời cho token.
func (d *tokenDirectory) set(token, source string, v identity.Verdict) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.answers == nil {
		d.answers = map[[32]byte]tokenAnswer{}
	}
	d.answers[identity.TokenSum(token)] = tokenAnswer{source: source, verdict: v}
}

// Lookup thoả identity.Directory.
func (d *tokenDirectory) Lookup(k identity.Kind, sum [32]byte) (string, identity.Verdict) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a, ok := d.answers[sum]
	if !ok || k != identity.KindToken {
		return "", identity.Unknown
	}
	return a.source, a.verdict
}

// LookupAddr thoả identity.Directory: các bài HTTP không mở cửa syslog không mã hoá.
func (d *tokenDirectory) LookupAddr(identity.Channel, netip.Addr) (string, identity.Verdict) {
	return "", identity.Unknown
}

// Token mẫu của các bài: đúng dạng, không phải token thật.
const (
	bastionToken = "sgo_bastion-token-cua-bai-thu" //nolint:gosec // G101: token bịa của bài thử
	webToken     = "sgo_web-token-cua-bai-thu"     //nolint:gosec // G101: token bịa của bài thử
)

var testInstall = uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")

// door là cửa HTTP dựng trên Kafka giả và bảng token giả, kèm thứ để bài soi.
type door struct {
	*httpDoor
	kafka *heldKafka
	queue *fakeQueue
	dir   *tokenDirectory
	reg   *prometheus.Registry
	// logs là mọi dòng log, mức DEBUG trở lên.
	logs *syncBuffer
	// ctx sống tới khi shutdown được gọi: lệnh tắt cổng.
	ctx      context.Context
	shutdown context.CancelFunc
	// limit là hạn mức của mọi nguồn, byte mỗi giây; bài đổi được lúc đang chạy.
	limit *atomic.Int64
}

// syncBuffer là bộ đệm log ghi được từ nhiều goroutine.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

// Write thoả io.Writer.
func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// String trả mọi thứ đã ghi.
func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// fakeQueue là phép đo hàng đợi do bài quyết: why rỗng là còn chỗ.
type fakeQueue struct {
	mu   sync.Mutex
	why  string
	held func() int64 // nil: không hỏi
	saw  []int64      // held trả gì ở mỗi lần Open
}

// set đổi câu trả lời của Open.
func (q *fakeQueue) set(why string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.why = why
}

// Open thoả queue.
func (q *fakeQueue) Open() (ok bool, why string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.held != nil {
		q.saw = append(q.saw, q.held())
	}
	return q.why == "", q.why
}

// Wait thoả queue; cửa HTTP không gọi nó.
func (q *fakeQueue) Wait(context.Context) error { return nil }

// newDoor dựng cửa HTTP với hai trần limits; token của bastion và web-01 đã khai.
func newDoor(t *testing.T, limits publish.Limits) *door {
	t.Helper()
	k := &heldKafka{}
	reg := prometheus.NewRegistry()
	pub, err := publish.New(k, "ingest.raw", limits, reg)
	if err != nil {
		t.Fatal(err)
	}
	m := newMetrics()
	if err := m.register(reg); err != nil {
		t.Fatal(err)
	}
	dir := &tokenDirectory{}
	dir.set(bastionToken, "bastion", identity.Known)
	dir.set(webToken, "web-01", identity.Known)
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	q := &fakeQueue{}
	limit := &atomic.Int64{}
	limit.Store(DefaultByteLimit)
	return &door{
		httpDoor: &httpDoor{
			log:       slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			install:   testInstall,
			gatewayID: "gw-1",
			dir:       dir,
			pub:       pub,
			queue:     q,
			quota:     quota.New(func(string) int64 { return limit.Load() }, nil),
			hits:      newQuotaHits(),
			m:         m,
			stop:      ctx,
			fail:      func(error) {},
		},
		kafka: k, queue: q, dir: dir, reg: reg, logs: logs, ctx: ctx, shutdown: cancel, limit: limit,
	}
}

// call là một yêu cầu gửi tới cửa; trường để trống lấy giá trị của một lô đúng.
type call struct {
	method, path string
	// auth là các header Authorization; nil là một header mang token của bastion.
	auth []string
	// header là các header khác.
	header http.Header
	body   string
	// chunked gửi thân không khai độ dài.
	chunked bool
}

// request dựng yêu cầu HTTP của c.
func (c call) request(ctx context.Context) *http.Request {
	if c.method == "" {
		c.method = http.MethodPost
	}
	if c.path == "" {
		c.path = ingestPath
	}
	r := httptest.NewRequestWithContext(ctx, c.method, c.path, strings.NewReader(c.body))
	if c.chunked {
		r.ContentLength = -1
	}
	if c.auth == nil {
		c.auth = []string{"Bearer " + bastionToken}
	}
	for _, v := range c.auth {
		r.Header.Add("Authorization", v)
	}
	maps.Copy(r.Header, c.header)
	return r
}

// do chạy một yêu cầu tới khi có câu trả lời.
func (d *door) do(ctx context.Context, c call) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	d.ServeHTTP(w, c.request(ctx))
	return w
}

// start chạy yêu cầu ở goroutine riêng, cho bài cần trả lời Kafka trong lúc nó đang chờ.
func (d *door) start(ctx context.Context, c call) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- d.do(ctx, c) }()
	return done
}

// problemType đọc đuôi của "type" trong thân lỗi problem+json.
func problemType(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q, muốn application/problem+json", ct)
	}
	var p struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
		t.Fatalf("thân %q: %v", w.Body.String(), err)
	}
	if p.Status != w.Code {
		t.Errorf("status trong thân %d, mã trả lời %d", p.Status, w.Code)
	}
	return strings.TrimPrefix(p.Type, "urn:siem:problem:")
}

// expectProblem kiểm mã và type của câu trả lời lỗi; 503 và 429 phải kèm Retry-After. 503 vì hàng đợi đầy
// mang 30 giây, mọi 503 khác mang 1 tới 5.
func expectProblem(t *testing.T, w *httptest.ResponseRecorder, code int, kind string) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("mã %d %s, muốn %d %s", w.Code, w.Body.String(), code, kind)
	}
	if got := problemType(t, w); got != kind {
		t.Errorf("type = %q, muốn %q", got, kind)
	}
	retry := w.Header().Get("Retry-After")
	switch code {
	case http.StatusServiceUnavailable:
		if s, err := strconv.Atoi(retry); err != nil || s < 1 || s > 5 && s != retryWhenFull {
			t.Errorf("Retry-After = %q, muốn 1 tới 5, hay 30 khi hàng đợi đầy", retry)
		}
	case http.StatusTooManyRequests:
		if retry != "1" {
			t.Errorf("Retry-After = %q, muốn 1", retry)
		}
	default:
		if retry != "" {
			t.Errorf("Retry-After = %q ở mã %d, muốn không có", retry, code)
		}
	}
}

// expectAccepted kiểm câu trả lời 200 đúng từng byte.
func expectAccepted(t *testing.T, w *httptest.ResponseRecorder, body string) {
	t.Helper()
	if got := strings.TrimSpace(w.Body.String()); w.Code != http.StatusOK || got != body {
		t.Fatalf("trả lời %d %s, muốn 200 %s", w.Code, got, body)
	}
}

// keyed là header Idempotency-Key của lô id.
func keyed(id string) http.Header { return http.Header{"Idempotency-Key": {id}} }

// twelveLines là thân 12 dòng của ví dụ ở LLD 03 mục 3.8.
var twelveLines = strings.Repeat("Failed password for root from 45.9.1.2 port 4022 ssh2\n", 12)

// 200 chỉ tới sau khi Kafka xác nhận CẢ lô (INV-01). Thiếu một, hay hỏng một, thì là 503; chờ tối
// đa 10 giây kể từ lúc gửi.
func TestIngest_200OnlyAfterAllAcks_INV01(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// last là việc Kafka làm với bản ghi thứ 12 sau khi đã xác nhận 11 bản.
		last func(*testing.T, *heldKafka)
		code int
	}{
		{name: "xác nhận đủ", code: http.StatusOK, last: func(t *testing.T, k *heldKafka) { k.answer(t, 1, nil) }},
		{name: "bản thứ 12 bị từ chối", code: http.StatusServiceUnavailable, last: func(t *testing.T, k *heldKafka) { k.answer(t, 1, errRejected) }},
		{name: "bản thứ 12 không bao giờ tới", code: http.StatusServiceUnavailable, last: func(*testing.T, *heldKafka) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				d := newDoor(t, publish.Limits{})
				done := d.start(t.Context(), call{header: keyed("b-7"), body: twelveLines})
				unanswered := func(at string) {
					t.Helper()
					synctest.Wait()
					select {
					case w := <-done:
						t.Fatalf("%s: đã trả lời %d %s", at, w.Code, w.Body.String())
					default:
					}
				}
				unanswered("chưa xác nhận gì")
				d.kafka.answer(t, 11, nil)
				unanswered("11 trên 12")
				time.Sleep(ackTimeout - time.Millisecond)
				unanswered("sát hạn")
				tt.last(t, d.kafka)
				w := <-done // bản không bao giờ tới: đồng hồ giả đi tiếp tới hạn
				if tt.code == http.StatusOK {
					expectAccepted(t, w, `{"batch":"b-7","accepted":12}`)
					return
				}
				expectProblem(t, w, tt.code, "unavailable")
				if !strings.Contains(w.Body.String(), "Idempotency-Key") {
					t.Errorf("thân không dặn gửi lại cùng mã lô: %s", w.Body.String())
				}
			})
		})
	}
}

// Không token đúng thì 401 với cùng một thân, kết nối bị đóng, và không byte nào của thân được giao
// (T-05). Xác thực đứng trước đường dẫn và phương thức.
func TestIngest_Unauthorized_T05(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		call   call
		reason string
	}{
		{name: "không header", call: call{auth: []string{}}, reason: "malformed"},
		{name: "hai header", call: call{auth: []string{"Bearer " + bastionToken, "Bearer " + webToken}}, reason: "malformed"},
		{name: "không phải Bearer", call: call{auth: []string{"Basic " + bastionToken}}, reason: "malformed"},
		{name: "token không có sgo_", call: call{auth: []string{"Bearer abc"}}, reason: "malformed"},
		{name: "token lạ", call: call{auth: []string{"Bearer sgo_khong-ai-khai"}}, reason: "unknown"},
		{name: "đã thu hồi", call: call{auth: []string{"Bearer sgo_revoked"}}, reason: "revoked"},
		{name: "bị chặn khẩn", call: call{auth: []string{"Bearer sgo_blocked"}}, reason: "blocked"},
		{name: "đường khác cũng 401 trước", call: call{auth: []string{}, path: "/admin", method: http.MethodGet}, reason: "malformed"},
	}
	var first string
	for _, tt := range tests { // tuần tự để so thân giữa các ca
		d := newDoor(t, publish.Limits{})
		d.dir.set("sgo_revoked", "", identity.Revoked)
		d.dir.set("sgo_blocked", "", identity.Blocked)
		c := tt.call
		c.body = "một dòng\n"
		w := d.do(t.Context(), c)
		expectProblem(t, w, http.StatusUnauthorized, "unauthenticated")
		if w.Header().Get("Connection") != "close" || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s: header %v, muốn đóng kết nối và WWW-Authenticate", tt.name, w.Header())
		}
		if first == "" {
			first = w.Body.String()
		} else if w.Body.String() != first {
			t.Errorf("%s: thân %s khác ca đầu %s: lộ lý do", tt.name, w.Body.String(), first)
		}
		if got := counter(t, d.reg, "siem_ingest_auth_rejected_total", "http", tt.reason); got != 1 {
			t.Errorf("%s: auth_rejected{http,%s} = %v, muốn 1", tt.name, tt.reason, got)
		}
		if n := len(d.kafka.sent(t)); n != 0 {
			t.Errorf("%s: %d bản ghi được giao", tt.name, n)
		}
	}
}

// counter đọc một counter hay gauge có các giá trị nhãn labels (door và reason, hay code); 0 khi chưa
// có chuỗi đó.
func counter(t *testing.T, reg *prometheus.Registry, name string, labels ...string) float64 {
	t.Helper()
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
	metric:
		for _, m := range mf.GetMetric() {
			values := map[string]bool{}
			for _, l := range m.GetLabel() {
				values[l.GetValue()] = true
			}
			for _, want := range labels {
				if !values[want] {
					continue metric
				}
			}
			// Getter của protobuf chịu nil: số đo chỉ mang một trong hai.
			return m.GetCounter().GetValue() + m.GetGauge().GetValue()
		}
	}
	return 0
}

// Lỗi phía siem-go là 503 kèm Retry-After, không bao giờ 500 hay 401 (ca nano số 4): chưa có bảng
// nguồn, tiến trình đầy, producer từ chối, và cả panic.
func TestIngest_ErrorsAreOurs_Nano4(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(*testing.T, *door)
	}{
		{name: "chưa có bản chụp thì không 401", setup: func(_ *testing.T, d *door) {
			d.dir.set(bastionToken, "", identity.Unsure)
		}},
		{name: "tiến trình hết chỗ", setup: func(t *testing.T, d *door) {
			b, err := d.pub.Admit("web-01", publish.DefaultTotalQueueBytes)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Close)
		}},
		{name: "producer từ chối bản ghi", setup: func(_ *testing.T, d *door) { d.kafka.reject = errRejected }},
		{name: "panic trong handler", setup: func(_ *testing.T, d *door) { d.httpDoor.dir = panicDirectory{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			tt.setup(t, d)
			w := httptest.NewRecorder()
			recoverPanic(d.httpDoor, d.log).ServeHTTP(w, call{body: "một dòng\n"}.request(t.Context()))
			expectProblem(t, w, http.StatusServiceUnavailable, "unavailable")
			if s := d.logs.String(); strings.Contains(s, "giá trị panic bí mật") {
				t.Errorf("log chép giá trị panic: %s", s)
			}
		})
	}
}

// panicDirectory làm handler panic, với một giá trị không được lộ ra log.
type panicDirectory struct{}

// Lookup thoả identity.Directory.
func (panicDirectory) Lookup(identity.Kind, [32]byte) (string, identity.Verdict) {
	panic("giá trị panic bí mật")
}

// LookupAddr thoả identity.Directory: cửa HTTP không tra địa chỉ.
func (panicDirectory) LookupAddr(identity.Channel, netip.Addr) (string, identity.Verdict) {
	return "", identity.Unknown
}

// Loaded thoả identity.Directory.
func (panicDirectory) Loaded() bool { return true }

// Mỗi trần một ca, ở đúng trần và quá trần (T-23). Lô bị từ chối thì không dòng nào vào Kafka, và
// chỗ đã giữ được trả.
func TestIngest_Limits_T23(t *testing.T) {
	t.Parallel()
	full := strings.Repeat("a", maxBodyBytes)
	tests := []struct {
		name string
		call call
		code int
		kind string
	}{
		{name: "thân đúng 4 MiB", call: call{body: full}, code: http.StatusOK},
		{name: "thân quá 4 MiB, khai độ dài", call: call{body: full + "a"}, code: 413, kind: "body-too-large"},
		{name: "thân quá 4 MiB, không khai", call: call{body: full + "a", chunked: true}, code: 413, kind: "body-too-large"},
		{name: "10.000 dòng", call: call{body: strings.Repeat("a\n", maxRecordsPerBatch)}, code: http.StatusOK},
		{name: "10.001 dòng", call: call{body: strings.Repeat("a\n", maxRecordsPerBatch+1)}, code: 413, kind: "too-many-records"},
		{name: "thân rỗng", call: call{}, code: 400, kind: "empty-body"},
		{name: "toàn dòng trống", call: call{body: "\n \n\r\n"}, code: 400, kind: "empty-body"},
		{name: "mã lô 128 ký tự", call: call{body: "a", header: keyed(strings.Repeat("k", maxBatchIDLen))}, code: http.StatusOK},
		{name: "mã lô 129 ký tự", call: call{body: "a", header: keyed(strings.Repeat("k", maxBatchIDLen+1))}, code: 400, kind: "bad-idempotency-key"},
		{name: "mã lô rỗng", call: call{body: "a", header: keyed("")}, code: 400, kind: "bad-idempotency-key"},
		{name: "mã lô ngoài ASCII", call: call{body: "a", header: keyed("lô-1")}, code: 400, kind: "bad-idempotency-key"},
		{name: "hai mã lô", call: call{body: "a", header: http.Header{"Idempotency-Key": {"1", "2"}}}, code: 400, kind: "bad-idempotency-key"},
		// gzip được nhận từ ticket 54 (gzip_test.go); kiểu nén khác vẫn bị từ chối.
		{name: "thân nén kiểu khác", call: call{body: "a", header: http.Header{"Content-Encoding": {"br"}}}, code: 415, kind: "unsupported-encoding"},
		{name: "identity được nhận", call: call{body: "a", header: http.Header{"Content-Encoding": {"identity"}}}, code: http.StatusOK},
		{name: "đường khác", call: call{body: "a", path: "/ingest/"}, code: 404, kind: "not-found"},
		{name: "không phải POST", call: call{method: http.MethodGet}, code: 405, kind: "method-not-allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			w := d.do(t.Context(), tt.call)
			if tt.code == http.StatusOK {
				if w.Code != http.StatusOK {
					t.Fatalf("trả lời %d %s, muốn 200", w.Code, w.Body.String())
				}
			} else {
				expectProblem(t, w, tt.code, tt.kind)
				if n := len(d.kafka.sent(t)); n != 0 {
					t.Errorf("%d bản ghi được giao dù lô bị từ chối", n)
				}
			}
			// Mọi chỗ đã trả: cả trần còn nguyên cho một lô khác của cùng nguồn.
			all, err := d.pub.Admit("bastion", publish.DefaultTotalQueueBytes)
			if err != nil {
				t.Fatalf("chỗ còn bị giữ: %v", err)
			}
			all.Close()
		})
	}
}

// Dòng quá 256 KiB bị cắt, được đếm và báo trong câu trả lời; event_id băm trên cả dòng.
func TestIngest_LongLineTruncated_INV10(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	long := strings.Repeat("x", 400_000)
	expectAccepted(t, d.do(t.Context(), call{header: keyed("b-7"), body: "ngắn\n" + long + "\n"}),
		`{"batch":"b-7","accepted":2,"truncated":1}`)
	recs := d.kafka.sent(t)
	want := ids.HTTPEventID(testInstall, "bastion", "b-7", 1, []byte(long))
	if got := recs[1]; len(got.GetPayload()) != envelope.MaxRecordBytes || !got.GetTruncated() ||
		got.GetOriginalSize() != 400_000 || !bytes.Equal(got.GetEventId(), want[:]) {
		t.Errorf("bản ghi dài: payload %d byte, truncated %v, original_size %d, event_id %x (muốn %x)",
			len(got.GetPayload()), got.GetTruncated(), got.GetOriginalSize(), got.GetEventId(), want)
	}
	if got := counter(t, d.reg, "siem_ingest_truncated_records_total", "bastion", "http"); got != 1 {
		t.Errorf("truncated_records_total = %v, muốn 1", got)
	}
}

// TestIngest_LongLinesDifferOnlyInTail_INV11: hai dòng quá trần chỉ khác nhau ở byte cuối được lưu
// cùng một payload nhưng phải mang hai event_id, vì mã băm trên cả dòng trước khi cắt. Băm sau khi cắt
// thì hai sự kiện thành một, và phép đếm theo event_id mất một cái mà không ai biết. Hai dòng đi trong
// hai lần gửi CÙNG mã lô, cùng vị trí: vị trí cũng được băm, nên đặt chúng chung một lô thì mã luôn
// khác và bài không thử được gì.
func TestIngest_LongLinesDifferOnlyInTail_INV11(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	head := strings.Repeat("x", envelope.MaxRecordBytes)
	for _, tail := range []string{"a", "b"} {
		expectAccepted(t, d.do(t.Context(), call{header: keyed("b-9"), body: head + tail + "\n"}),
			`{"batch":"b-9","accepted":1,"truncated":1}`)
	}
	recs := d.kafka.sent(t)
	if !bytes.Equal(recs[0].GetPayload(), recs[1].GetPayload()) || recs[0].GetRecordIndex() != recs[1].GetRecordIndex() {
		t.Fatal("hai bản ghi khác payload hay vị trí: bài không còn thử đúng phần bị cắt")
	}
	if bytes.Equal(recs[0].GetEventId(), recs[1].GetEventId()) {
		t.Errorf("hai dòng khác đuôi cùng event_id %x", recs[0].GetEventId())
	}
}

// Một mảng JSON ra mỗi phần tử một sự kiện, giữ nguyên byte (INV-01); mảng hỏng thì không dòng nào
// vào Kafka. Chỉ đi đường mảng khi Content-Type là application/json VÀ thân mở đầu bằng "[".
func TestIngest_JSONArray_INV01(t *testing.T) {
	t.Parallel()
	elements := make([]string, 500)
	for i := range elements {
		elements[i] = `{"log": "sshd: Failed password", "n": ` + strconv.Itoa(i) + `}`
	}
	array := "[" + strings.Join(elements, ",") + "]"
	tests := []struct {
		name        string
		contentType string
		body        string
		want        []string // payload của từng bản ghi, theo thứ tự
		code        int
		kind        string
	}{
		{name: "500 phần tử", contentType: "application/json", body: array, want: elements},
		{name: "có charset, có khoảng trắng đầu", contentType: "Application/JSON; charset=utf-8", body: "\r\n [1,\n2]\n", want: []string{"1", "2"}},
		{name: "json mà không mở bằng [", contentType: "application/json", body: "{\"a\":1}\n{\"a\":2}\n", want: []string{`{"a":1}`, `{"a":2}`}},
		{name: "[ mà không phải json", contentType: "text/plain", body: "[1,2]\n[3]", want: []string{"[1,2]", "[3]"}},
		{name: "[ không có Content-Type", body: "[1,2]", want: []string{"[1,2]"}},
		{name: "mảng đứt giữa chừng", contentType: "application/json", body: array[:len(array)/2], code: 400, kind: "bad-json-array"},
		{name: "chữ sau mảng", contentType: "application/json", body: array + "x", code: 400, kind: "bad-json-array"},
		{name: "lồng quá sâu", contentType: "application/json", body: strings.Repeat("[", 100_000), code: 400, kind: "bad-json-array"},
		{name: "mảng rỗng", contentType: "application/json", body: "[]", code: 400, kind: "empty-body"},
		{name: "quá 10.000 phần tử", contentType: "application/json", body: "[" + strings.Repeat("1,", maxRecordsPerBatch) + "1]", code: 413, kind: "too-many-records"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			d := newDoor(t, publish.Limits{})
			d.kafka.auto = true
			header := keyed("b-1")
			if tt.contentType != "" {
				header.Set("Content-Type", tt.contentType)
			}
			w := d.do(t.Context(), call{header: header, body: tt.body})
			recs := d.kafka.sent(t)
			if tt.code != 0 {
				expectProblem(t, w, tt.code, tt.kind)
				if len(recs) != 0 {
					t.Errorf("%d bản ghi được giao dù lô bị từ chối", len(recs))
				}
				return
			}
			expectAccepted(t, w, `{"batch":"b-1","accepted":`+strconv.Itoa(len(tt.want))+`}`)
			for i, rec := range recs {
				want := ids.HTTPEventID(testInstall, "bastion", "b-1", uint64(i), []byte(tt.want[i])) //nolint:gosec // G115: i không âm
				if string(rec.GetPayload()) != tt.want[i] || !bytes.Equal(rec.GetEventId(), want[:]) {
					t.Fatalf("bản ghi %d: payload %q, muốn %q", i, rec.GetPayload(), tt.want[i])
				}
			}
		})
	}
}

// Thân tự khai nguồn khác bằng mọi cách thì bản ghi vẫn thuộc nguồn của token (INV-03, T-01).
func TestIngest_BodyClaimsOtherSource_INV03_T01(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	lines := []string{
		`{"source_id":"web-01","siem":{"source_id":"web-01"},"message":"x"}`,
		"Dec 24 09:01:12 web-01 sshd[811]: Failed password for root from 45.9.1.2 port 4022 ssh2",
	}
	header := keyed("b-1")
	header["X-Source-Id"] = []string{"web-01"}
	expectAccepted(t, d.do(t.Context(), call{header: header, body: strings.Join(lines, "\n")}), `{"batch":"b-1","accepted":2}`)
	for i, rec := range d.kafka.sent(t) {
		want := ids.HTTPEventID(testInstall, "bastion", "b-1", uint64(i), []byte(lines[i]))
		if rec.GetSourceId() != "bastion" || !bytes.Equal(rec.GetEventId(), want[:]) ||
			rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN ||
			rec.GetChannel() != ingestv1.Channel_CHANNEL_HTTP || string(rec.GetPayload()) != lines[i] {
			t.Errorf("bản ghi %d: nguồn %q, auth %v, kênh %v, payload %q", i, rec.GetSourceId(), rec.GetSourceAuth(), rec.GetChannel(), rec.GetPayload())
		}
	}
}

// Cùng mã lô và cùng thân ra cùng event_id (gửi lại không nhân đôi); đổi nội dung một dòng thì dòng
// đó ra mã khác, nên người có token không đè được sự kiện cũ (INV-11, T-32).
func TestIngest_SameKeyOtherContent_T32(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	for _, body := range []string{"một\nhai", "một\nhai", "một\nHAI"} {
		expectAccepted(t, d.do(t.Context(), call{header: keyed("b-1"), body: body}), `{"batch":"b-1","accepted":2}`)
	}
	recs := d.kafka.sent(t)
	id := func(i int) string { return string(recs[i].GetEventId()) }
	if id(0) != id(2) || id(1) != id(3) {
		t.Error("gửi lại đúng thân ra event_id khác")
	}
	if id(4) != id(0) || id(5) == id(1) {
		t.Error("đổi nội dung dòng 2: dòng 1 phải giữ mã, dòng 2 phải đổi mã")
	}
}

// Không có Idempotency-Key thì siem-go sinh UUIDv7, trả lại nó, và đếm: gửi lại là nhân đôi.
func TestIngest_GeneratesBatchID(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	var got struct{ Batch string }
	if err := json.Unmarshal(d.do(t.Context(), call{body: "a"}).Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if id, err := uuid.Parse(got.Batch); err != nil || id.Version() != 7 {
		t.Errorf("batch = %q, muốn UUIDv7", got.Batch)
	}
	if rec := d.kafka.sent(t)[0]; rec.GetIdempotencyKey() != got.Batch {
		t.Errorf("bản ghi mang mã lô %q, câu trả lời %q", rec.GetIdempotencyKey(), got.Batch)
	}
	// Lô bị từ chối không vào Kafka, nên không thể bị nhân đôi: không đếm.
	d.do(t.Context(), call{body: "\n \n"})
	// Số cho trang nguồn: mọi lô đã giao, và trong đó bao nhiêu lô không có mã; lấy rồi thì đếm lại từ đầu.
	d.do(t.Context(), call{header: keyed("lo-1"), body: "b"})
	d.do(t.Context(), call{auth: []string{"Bearer " + webToken}, header: keyed("lo-2"), body: "c"})
	want := map[string]BatchCount{"bastion": {Batches: 2, Unnamed: 1}, "web-01": {Batches: 1}}
	if got := d.m.batches.take(); !maps.Equal(got, want) {
		t.Errorf("số lô = %v, muốn %v", got, want)
	}
	if got := d.m.batches.take(); len(got) != 0 {
		t.Errorf("lấy lần hai = %v, muốn rỗng", got)
	}
	if n := counter(t, d.reg, "siem_ingest_batches_without_key_total", "bastion"); n != 1 {
		t.Errorf("batches_without_key_total = %v, muốn 1", n)
	}
}

// Một nguồn gửi dồn khi Kafka chậm thì chỉ nó bị 429; nguồn khác vẫn được nhận (T-03).
func TestIngest_OneNoisySource_T03(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{PerSource: 4 << 10, Total: 1 << 20})
		// Lô đầu của bastion chiếm hết phần của nó và nằm chờ Kafka.
		first := d.start(t.Context(), call{body: strings.Repeat("a", 4<<10)})
		synctest.Wait()
		expectProblem(t, d.do(t.Context(), call{body: "b"}), http.StatusTooManyRequests, "source-busy")
		web := d.start(t.Context(), call{auth: []string{"Bearer " + webToken}, header: keyed("w-1"), body: "c"})
		synctest.Wait()
		d.kafka.answer(t, 2, nil)
		expectAccepted(t, <-web, `{"batch":"w-1","accepted":1}`)
		<-first
	})
}

// untouched là thân mà ai đọc thì bài hỏng.
type untouched struct{ t *testing.T }

// Read thoả io.Reader.
func (u untouched) Read([]byte) (int, error) {
	u.t.Error("thân đã bị đọc dù lô sẽ bị trả lại")
	return 0, io.EOF
}

// TestQueue_HTTPAnswersBeforeBody: hàng đợi gần đầy thì trả 503 kèm 30 giây trước khi đọc byte nào của thân,
// không giao gì cho Kafka, trả lại chỗ đã giữ, và log lý do. Hết đầy thì nhận tiếp. Yêu cầu sai vẫn nhận
// đúng lỗi của nó: đang đầy không phải cớ để giấu một token hỏng. Lúc hỏi, chỗ của chính yêu cầu đã được
// tính, nếu không thì nhiều yêu cầu cùng lúc cùng lọt qua một khe.
func TestQueue_HTTPAnswersBeforeBody(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	d.queue.held = d.pub.Held
	const why = "kafka disk has only 4.9 GB left"
	d.queue.set(why)

	r := call{header: keyed("b-1")}.request(t.Context())
	r.Body, r.ContentLength = io.NopCloser(untouched{t}), 5000
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	expectProblem(t, w, http.StatusServiceUnavailable, "unavailable")
	if got := w.Header().Get("Retry-After"); got != "30" {
		t.Errorf("Retry-After = %q, muốn 30", got)
	}
	if strings.Contains(w.Body.String(), "GB") {
		t.Errorf("câu trả lời nói chuyện nội bộ với người gửi: %s", w.Body.String())
	}
	if !strings.Contains(d.logs.String(), why) {
		t.Errorf("log không nêu lý do %q:\n%s", why, d.logs.String())
	}
	if n := len(d.kafka.sent(t)); n != 0 || d.pub.Held() != 0 {
		t.Errorf("giao %d bản ghi, còn giữ %d byte; muốn 0 và 0", n, d.pub.Held())
	}
	if !slices.Equal(d.queue.saw, []int64{5000}) {
		t.Errorf("lúc hỏi hàng đợi, cửa đang giữ %v byte; muốn [5000], tức đã gồm chính yêu cầu này", d.queue.saw)
	}
	expectProblem(t, d.do(t.Context(), call{auth: []string{"Bearer sgo_la"}, body: "a"}), http.StatusUnauthorized, "unauthenticated")

	d.queue.set("")
	expectAccepted(t, d.do(t.Context(), call{header: keyed("b-1"), body: "a"}), `{"batch":"b-1","accepted":1}`)
}

// Token bị thu hồi trong lúc thân còn đang tới thì lô không được nhận (INV-09).
func TestIngest_RevokedWhileReading_INV09(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	r := call{}.request(t.Context())
	// Thân chỉ được đọc sau lần tra đầu: đổi bảng đúng lúc đó.
	r.Body = io.NopCloser(&revokeOnRead{dir: d.dir, r: strings.NewReader("a")})
	r.ContentLength = 1
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	expectProblem(t, w, http.StatusUnauthorized, "unauthenticated")
	if n := len(d.kafka.sent(t)); n != 0 {
		t.Errorf("%d bản ghi được giao sau khi token đã thu hồi", n)
	}
}

// revokeOnRead thu hồi token của bastion ở lần đọc đầu tiên của thân.
type revokeOnRead struct {
	dir *tokenDirectory
	r   io.Reader
}

// Read thoả io.Reader.
func (r *revokeOnRead) Read(p []byte) (int, error) {
	r.dir.set(bastionToken, "", identity.Revoked)
	return r.r.Read(p)
}

// Client bỏ đi khi đang chờ Kafka: được đếm riêng, và bản ghi vẫn đi tiếp.
func TestIngest_ClientGone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := newDoor(t, publish.Limits{})
		ctx, leave := context.WithCancel(t.Context())
		done := d.start(ctx, call{body: "a"})
		synctest.Wait()
		leave()
		expectProblem(t, <-done, http.StatusServiceUnavailable, "unavailable")
		if !strings.Contains(d.logs.String(), `"status":499`) {
			t.Errorf("log không ghi 499:\n%s", d.logs.String())
		}
		if n := counter(t, d.reg, "siem_ingest_client_gone_total"); n != 1 {
			t.Errorf("client_gone_total = %v, muốn 1", n)
		}
		d.kafka.answer(t, 1, nil)
		if got := d.pub.Counter().Snapshot(); len(got) != 1 {
			t.Errorf("bản ghi của client đã đi không được đếm: %v", got)
		}
	})
}

// Mỗi lô một dòng INFO đủ để truy lại (T-24); không token, không thân, không header Authorization
// trong log (T-17).
func TestIngest_LogsOneLinePerBatch_T24(t *testing.T) {
	t.Parallel()
	d := newDoor(t, publish.Limits{})
	d.kafka.auto = true
	const secretLine = "matkhau=hunter2" //nolint:gosec // G101: mật khẩu bịa, bài kiểm nó không vào log
	d.do(t.Context(), call{header: keyed("b-1"), body: secretLine})
	d.do(t.Context(), call{auth: []string{"Bearer sgo_token-la-khong-duoc-lo"}, body: secretLine})
	logs := d.logs.String()
	for _, leak := range []string{"hunter2", "token-cua-bai-thu", "token-la-khong-duoc-lo", "Bearer"} {
		if strings.Contains(logs, leak) {
			t.Errorf("log chứa %q:\n%s", leak, logs)
		}
	}
	var batches []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(logs), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("dòng log %q: %v", line, err)
		}
		if entry["level"] == "INFO" {
			batches = append(batches, entry)
		}
	}
	if len(batches) != 1 {
		t.Fatalf("%d dòng INFO, muốn đúng 1 (lô được nhận; 401 ở DEBUG):\n%s", len(batches), logs)
	}
	for key, want := range map[string]any{"batch": "b-1", "source_id": "bastion", "count": 1.0, "status": 200.0} {
		if batches[0][key] != want {
			t.Errorf("log %s = %v, muốn %v", key, batches[0][key], want)
		}
	}
}
