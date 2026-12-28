package ingest

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	ingestPath = "/ingest"
	// maxBodyBytes, maxRecordsPerBatch, maxBatchIDLen là trần của một lô (LLD 03 mục 5, T-23).
	maxBodyBytes       = 4 << 20
	maxRecordsPerBatch = 10_000
	maxBatchIDLen      = 128
	// retryWhenFull là số giây của Retry-After khi hàng đợi gần đầy: nó vơi theo tốc độ của event-sink, nên
	// gửi lại sau một hai giây chỉ nhận thêm một 503.
	retryWhenFull = 30
	// ackTimeout là hạn chờ Kafka xác nhận cả lô, tính từ lúc giao. Quá hạn là 503: lô có thể đã
	// hoặc chưa được ghi, và nguồn gửi lại cùng mã lô.
	ackTimeout = 10 * time.Second
	// statusClientClosed chỉ có trong log và metric (quy ước của nginx, như cổng REST): client đã
	// đi trước khi Kafka trả lời. Trên dây vẫn là 503.
	statusClientClosed = 499
	// doorHTTP là nhãn door của các metric cho cửa này.
	doorHTTP = "http"
)

// queue là phép đo hàng đợi ingest.raw như hai cửa nhìn thấy; *kafkax.Fill hiện thực nó.
type queue interface {
	// Open trả lời ngay: còn được nhận thêm không, và nếu không thì vì sao.
	Open() (ok bool, why string)
	// Wait chặn tới khi được nhận tiếp, hay ctx huỷ (trả lỗi của ctx).
	Wait(ctx context.Context) error
}

// httpDoor là POST /ingest (LLD 03 mục 3.8): xác thực, đọc, tách, giữ chỗ, giao cho Kafka, chờ xác
// nhận rồi mới trả 200. Đây là biên tin cậy B1: mọi byte vào đều do người lạ gửi. An toàn khi dùng
// đồng thời.
type httpDoor struct {
	log       *slog.Logger
	install   uuid.UUID
	gatewayID string
	dir       identity.Directory
	pub       *publish.Publisher
	queue     queue
	m         metrics
	// stop bị huỷ khi cổng bắt đầu tắt: thân đang đọc dở bị bỏ ngay. Context nằm trong struct vì
	// nó là vòng đời của cả cổng, không phải của một yêu cầu.
	stop context.Context //nolint:containedctx // xem trên
	// fail dừng cả cổng khi ingest.raw bị tạo lại, như cửa syslog.
	fail context.CancelCauseFunc
}

// reply là câu trả lời của một yêu cầu cùng những gì log và metric cần.
type reply struct {
	status int
	kind   string // contract.Problem…; rỗng khi 200
	title  string
	detail string
	retry  int   // giây của Retry-After; 0 là không gửi
	cause  error // chỉ đi vào log
	// gone là client đã đi trước khi Kafka trả lời; chỉ đổi mã ghi vào log và metric.
	gone bool
	// keyless là nguồn không gửi Idempotency-Key, nên mã lô do siem-go sinh.
	keyless bool

	source    string
	batch     string
	lines     int // số bản ghi của lô, khi đã tách được
	truncated int
}

// problem đặt câu trả lời lỗi lên rep, giữ lại phần đã biết về lô.
func (rep reply) problem(status int, kind, title string) reply {
	rep.status, rep.kind, rep.title = status, kind, title
	return rep
}

// unavailable là 503: lỗi phía siem-go, nguồn gửi lại sau 1 tới 5 giây. Chờ ngẫu nhiên để mọi
// nguồn không cùng quay lại một lúc.
func (rep reply) unavailable(cause error) reply {
	rep = rep.problem(http.StatusServiceUnavailable, contract.ProblemUnavailable, "Cannot accept logs right now")
	// Một byte là đủ cho 5 giá trị; lệch 1/256 không đáng kể với một độ trễ rải. Dùng crypto/rand
	// vì mã sản phẩm không được import math/rand (depguard), như sink/writer.
	var b [1]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read không bao giờ trả lỗi (Go 1.24)
	rep.retry, rep.cause = int(b[0])%5+1, cause
	return rep
}

// maybeWritten là 503 của một lô đã giao cho Kafka: một phần, hay cả lô, có thể đã bền. Nguồn gửi
// lại cùng mã lô thì các dòng giữ nguyên event_id nên không bị đếm hai lần.
func (rep reply) maybeWritten(cause error) reply {
	rep = rep.unavailable(cause)
	rep.detail = "The batch may or may not have been written. Send it again with the same Idempotency-Key."
	return rep
}

// recorded là mã ghi vào log và metric: 499 khi client đã đi, dù câu trả lời trên dây là 503.
func (rep reply) recorded() int {
	if rep.gone {
		return statusClientClosed
	}
	return rep.status
}

// refused đổi lỗi giữ chỗ của publish thành câu trả lời: phần của nguồn đầy là 429, còn lại là 503.
func (rep reply) refused(err error) reply {
	if errors.Is(err, publish.ErrSourceBusy) {
		rep = rep.problem(http.StatusTooManyRequests, contract.ProblemSourceBusy, "Source is sending too fast")
		rep.retry = 1
		return rep
	}
	return rep.unavailable(err)
}

// ServeHTTP xử lý một yêu cầu rồi ghi câu trả lời, một dòng log và số đo.
func (d *httpDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rep := d.handle(w, r)
	d.respond(w, r, rep, time.Since(start))
}

// handle đi qua các bước của LLD 03 mục 3.8 theo đúng thứ tự: cái rẻ và cái chặn kẻ lạ làm trước.
// Xác thực đứng đầu, nên người không có token không làm máy chủ cấp bộ nhớ cho thân, cũng không
// biết được đường dẫn nào tồn tại.
func (d *httpDoor) handle(w http.ResponseWriter, r *http.Request) reply {
	var rep reply
	sum, ok := bearer(r)
	if !ok {
		d.m.authRejected.WithLabelValues(doorHTTP, reasonMalformed).Inc()
		return rep.unauthorized(errors.New(reasonMalformed))
	}
	source, rep, ok := d.identify(rep, sum)
	if !ok {
		return rep
	}
	rep.source = source
	if r.URL.Path != ingestPath {
		return rep.problem(http.StatusNotFound, contract.ProblemNotFound, "No such path")
	}
	if r.Method != http.MethodPost {
		return rep.problem(http.StatusMethodNotAllowed, contract.ProblemMethodNotAllowed, "This path accepts POST only")
	}
	for _, encoding := range r.Header.Values("Content-Encoding") {
		if !strings.EqualFold(encoding, "identity") {
			return rep.problem(http.StatusUnsupportedMediaType, contract.ProblemUnsupportedEncoding, "Compressed bodies are not accepted")
		}
	}
	batch, given, ok := batchID(r)
	if !ok {
		return rep.problem(http.StatusBadRequest, contract.ProblemBadIdempotencyKey,
			"Idempotency-Key must be a single header of 1 to 128 printable ASCII characters")
	}
	rep.batch, rep.keyless = batch, !given
	if r.ContentLength > maxBodyBytes {
		return rep.bodyTooLarge()
	}

	// Giữ chỗ TRƯỚC khi đọc. Không khai độ dài thì giữ cho trường hợp xấu nhất.
	reserve := r.ContentLength
	if reserve < 0 {
		reserve = maxBodyBytes
	}
	hold, err := d.pub.Admit(source, reserve)
	if err != nil {
		return rep.refused(err)
	}
	defer hold.Close()
	// Hỏi hàng đợi SAU khi giữ chỗ và TRƯỚC khi đọc thân. Chỗ vừa giữ đã nằm trong con số mà Open xét, nên
	// nhiều yêu cầu tới cùng lúc không cùng lọt qua một khe; và lô sẽ bị trả lại thì không tốn băng thông
	// nào. Đã qua đây thì lô được đi tới cùng, dù hàng đợi đầy lên trong lúc thân còn đang tới: phần của nó
	// đã được tính cho mọi người hỏi sau.
	if ok, why := d.queue.Open(); !ok {
		rep = rep.unavailable(errors.New(why))
		rep.detail, rep.retry = "The queue is nearly full, so siem-go has stopped accepting for now. This batch was not read; send it again later.", retryWhenFull
		return rep
	}
	body, rep, ok := d.readBody(w, r, rep)
	if !ok {
		return rep
	}
	return d.publish(r, rep, sum, hold, body)
}

// publish tách thân đã đọc thành bản ghi, giao cả lô cho Kafka và chờ kết quả.
func (d *httpDoor) publish(r *http.Request, rep reply, sum [32]byte, hold *publish.Batch, body []byte) reply {
	lines, err := splitBody(r.Header.Get("Content-Type"), body, maxRecordsPerBatch)
	switch {
	case errors.Is(err, errTooManyRecords):
		return rep.problem(http.StatusRequestEntityTooLarge, contract.ProblemTooManyRecords, "A batch holds at most 10,000 records")
	case err != nil:
		rep = rep.problem(http.StatusBadRequest, contract.ProblemBadJSONArray, "Body is not a valid JSON array")
		rep.detail = "The array must be closed, nest no deeper than 10,000 levels and have nothing after the final ]."
		rep.cause = err
		return rep
	case len(lines) == 0:
		return rep.problem(http.StatusBadRequest, contract.ProblemEmptyBody, "Body has no records")
	}
	rep.lines = len(lines)
	if err := hold.Grow(int64(len(lines)) * publish.LineOverhead); err != nil {
		return rep.refused(err)
	}
	// Hỏi lại sau khi đã đọc xong thân: client gửi chậm thì lần hỏi đầu đã cũ cả nửa phút, và token
	// có thể vừa bị thu hồi (INV-09). Cửa syslog cũng tra lại ở mỗi bản ghi.
	source, rep, ok := d.identify(rep, sum)
	if !ok {
		return rep
	}
	if source != rep.source {
		return rep.unauthorized(errors.New("token moved to another source")) // không xảy ra với bảng hiện tại
	}

	// Nguồn của bản ghi chỉ đến từ token, không từ thân hay header nào khác (INV-03, T-01).
	conn := envelope.Conn{
		Install:   d.install,
		Auth:      ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		SourceID:  source,
		Channel:   ingestv1.Channel_CHANNEL_HTTP,
		PeerAddr:  r.RemoteAddr,
		GatewayID: d.gatewayID,
	}
	receivedAt := time.Now()
	recs := make([]*ingestv1.RawRecord, len(lines))
	for i, l := range lines {
		recs[i] = envelope.BuildLine(conn, rep.batch, l.no, l.data, receivedAt)
		if recs[i].Truncated {
			rep.truncated++
		}
	}
	if rep.truncated > 0 {
		d.m.truncated.WithLabelValues(source, doorHTTP).Add(float64(rep.truncated))
	}

	result := hold.Send(recs)
	// Đếm sau khi đã giao: chỉ lô đã tới Kafka mới bị nhân đôi khi gửi lại.
	count := BatchCount{Batches: 1}
	if rep.keyless {
		d.m.withoutKey.WithLabelValues(source).Inc()
		count.Unnamed = 1
	}
	d.m.batches.add(source, count)
	timeout := time.NewTimer(ackTimeout)
	defer timeout.Stop()
	// Không chọn theo d.stop: khi tắt, lô đã giao được chờ nốt trong hạn của nó.
	select {
	case err := <-result:
		if err != nil {
			if errors.Is(err, kafkax.ErrTopicRecreated) {
				d.fail(err)
			}
			return rep.maybeWritten(err)
		}
		rep.status = http.StatusOK
		return rep
	case <-timeout.C:
		return rep.maybeWritten(errors.New("kafka did not acknowledge in time"))
	case <-r.Context().Done():
		// Bản ghi vẫn đi tiếp tới Kafka. net/http huỷ context cả khi client chỉ đóng chiều gửi mà
		// còn đọc, nên VẪN phải ghi 503: trả về mà không ghi gì thì net/http tự gửi 200 rỗng cho
		// một lô chưa bền (INV-01).
		d.m.clientGone.Inc()
		rep = rep.maybeWritten(errors.New("client gone before kafka answered"))
		rep.gone = true
		return rep
	}
}

// identify tra token trong bảng nguồn. ok = false thì out là câu trả lời: chưa đủ dữ liệu để nói
// (Unsure) là 503, không bao giờ 401, vì bảng chưa có hay quá cũ là lỗi phía siem-go; còn lại là
// 401 với cùng một câu cho mọi lý do, để không lộ token nào từng tồn tại.
func (d *httpDoor) identify(rep reply, sum [32]byte) (source string, out reply, ok bool) {
	source, verdict := d.dir.Lookup(identity.KindToken, sum)
	switch verdict {
	case identity.Known:
		return source, rep, true
	case identity.Unsure:
		d.m.authRejected.WithLabelValues(doorHTTP, verdict.String()).Inc()
		return "", rep.unavailable(errors.New(verdict.String())), false
	case identity.Unknown, identity.Revoked, identity.Blocked:
	}
	d.m.authRejected.WithLabelValues(doorHTTP, verdict.String()).Inc()
	out = rep.unauthorized(errors.New(verdict.String()))
	out.detail = "" // lý do chỉ đi vào log và metric
	return "", out, false
}

// unauthorized là 401. Cùng một câu cho thiếu token, token lạ, thu hồi và bị chặn.
func (rep reply) unauthorized(cause error) reply {
	rep = rep.problem(http.StatusUnauthorized, contract.ProblemUnauthenticated, "A valid Authorization: Bearer token is required")
	rep.cause = cause
	return rep
}

// bodyTooLarge là 413 cho thân quá 4 MiB.
func (rep reply) bodyTooLarge() reply {
	return rep.problem(http.StatusRequestEntityTooLarge, contract.ProblemBodyTooLarge, "Body is limited to 4 MiB")
}

// bearer lấy mã băm của token trong header Authorization. Đúng một header, dạng "Bearer sgo_…":
// hai header thì proxy phía trước và siem-go có thể chọn hai cái khác nhau.
func bearer(r *http.Request) ([32]byte, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return [32]byte{}, false
	}
	scheme, token, found := strings.Cut(values[0], " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(token, identity.TokenPrefix) {
		return [32]byte{}, false
	}
	return identity.TokenSum(token), true
}

// batchID trả mã lô: header Idempotency-Key, hoặc một UUIDv7 mới khi nguồn không gửi (given =
// false), và khi đó gửi lại là nhân đôi sự kiện. ok = false khi header sai: mã lô vào event_id, vào
// log và vào bản ghi, nên phải ngắn và in được.
func batchID(r *http.Request) (id string, given, ok bool) {
	values := r.Header.Values("Idempotency-Key")
	switch len(values) {
	case 0:
		// NewV7 chỉ lỗi khi crypto/rand hỏng, mà khi đó Go đã dừng tiến trình.
		return uuid.Must(uuid.NewV7()).String(), false, true
	case 1:
		id = values[0]
		if id == "" || len(id) > maxBatchIDLen || strings.ContainsFunc(id, func(c rune) bool { return c < ' ' || c > '~' }) {
			return "", true, false
		}
		return id, true, true
	default:
		return "", true, false
	}
}

// readBody đọc cả thân, tối đa maxBodyBytes. ok = false thì out là câu trả lời.
//
// Khi cổng bắt đầu tắt, hạn đọc của kết nối bị đặt về quá khứ để lời đọc đang chặn trả về ngay
// (LLD 03 mục 3.8). Hàm đó phải được gỡ trước khi chờ Kafka: đặt hạn đọc sau khi thân đã hết sẽ
// làm net/http tưởng client đã bỏ đi.
func (d *httpDoor) readBody(w http.ResponseWriter, r *http.Request, rep reply) (body []byte, out reply, ok bool) {
	rc := http.NewResponseController(w)
	// Lỗi của SetReadDeadline chỉ xảy ra khi w không hỗ trợ, như recorder của test.
	stopWatch := context.AfterFunc(d.stop, func() { _ = rc.SetReadDeadline(time.Now()) })
	var err error
	if r.ContentLength >= 0 {
		// Biết trước độ dài thì cấp đúng một lần; io.ReadAll lớn dần và có lúc giữ gấp đôi.
		body = make([]byte, r.ContentLength)
		_, err = io.ReadFull(r.Body, body)
	} else {
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	}
	if !stopWatch() {
		return nil, rep.unavailable(errors.New("shutting down")), false
	}
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return body, rep, true
	case errors.As(err, &tooLarge):
		return nil, rep.bodyTooLarge(), false
	case errors.Is(err, os.ErrDeadlineExceeded):
		return nil, rep.problem(http.StatusRequestTimeout, contract.ProblemRequestTimeout, "Body arrived too slowly"), false
	default:
		out = rep.problem(http.StatusBadRequest, contract.ProblemUnreadableBody, "Could not read the whole body")
		out.cause = err
		return nil, out, false
	}
}

// accepted là thân của 200.
type accepted struct {
	Batch    string `json:"batch"`
	Accepted int    `json:"accepted"`
	// Truncated là số dòng bị cắt ở envelope.MaxRecordBytes.
	Truncated int `json:"truncated,omitempty"`
}

// respond ghi câu trả lời, đếm và ghi một dòng log. Log có mã lô, nguồn và số dòng, đủ để tính lại
// event_id (T-24); không bao giờ có token, thân hay header Authorization. Lỗi ghi nghĩa là client
// đã đi, không còn gì để làm.
func (d *httpDoor) respond(w http.ResponseWriter, r *http.Request, rep reply, elapsed time.Duration) {
	d.m.requests.WithLabelValues(strconv.Itoa(rep.recorded())).Inc()
	d.m.seconds.Observe(elapsed.Seconds())
	d.logReply(r, rep, elapsed)
	writeReply(w, rep)
}

// writeReply ghi rep lên w: 200 là JSON, lỗi là problem+json (RFC 9457).
func writeReply(w http.ResponseWriter, rep reply) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	// Thân trả lời chép mã lô do client đặt: trình duyệt không được đoán kiểu.
	h.Set("X-Content-Type-Options", "nosniff")
	if rep.retry > 0 {
		h.Set("Retry-After", strconv.Itoa(rep.retry))
	}
	switch rep.status {
	case http.StatusUnauthorized:
		h.Set("WWW-Authenticate", "Bearer")
		h.Set("Connection", "close") // kẻ dò token phải mở kết nối mới cho mỗi lần thử
	case http.StatusMethodNotAllowed:
		h.Set("Allow", http.MethodPost)
	}
	if rep.status == http.StatusOK {
		h.Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(accepted{Batch: rep.batch, Accepted: rep.lines, Truncated: rep.truncated}) //nolint:errchkjson // chỉ lỗi khi client đã đi
		return
	}
	h.Set("Content-Type", "application/problem+json")
	w.WriteHeader(rep.status)
	_ = json.NewEncoder(w).Encode(struct { //nolint:errchkjson // chỉ lỗi khi client đã đi
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Detail string `json:"detail,omitempty"`
	}{rep.kind, rep.title, rep.status, rep.detail})
}

// logReply ghi dòng log của một yêu cầu. 401 và Unsure ở DEBUG: kẻ dò token, hay mọi nguồn khi
// chưa có bảng, không được làm đầy đĩa; metric đủ để thấy.
func (d *httpDoor) logReply(r *http.Request, rep reply, elapsed time.Duration) {
	level := slog.LevelInfo
	if rep.status == http.StatusUnauthorized || (rep.source == "" && rep.status == http.StatusServiceUnavailable) {
		level = slog.LevelDebug
	}
	attrs := []slog.Attr{
		slog.Int(logging.KeyStatus, rep.recorded()),
		slog.Duration(logging.KeyDuration, elapsed),
		slog.String(logging.KeyAddr, r.RemoteAddr),
	}
	if rep.source != "" {
		attrs = append(attrs, slog.String(logging.KeySourceID, rep.source))
	}
	if rep.batch != "" {
		attrs = append(attrs, slog.String(logging.KeyBatch, rep.batch), slog.Int(logging.KeyCount, rep.lines))
	}
	if rep.cause != nil {
		attrs = append(attrs, slog.Any(logging.KeyError, rep.cause))
	}
	d.log.LogAttrs(r.Context(), level, "http ingest request", attrs...)
}
