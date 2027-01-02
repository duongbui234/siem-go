package ingest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/ingest/publish"
	"github.com/duongbui234/siem-go/internal/ingest/quota"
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
	// maxQuotaRetry là Retry-After dài nhất khi nguồn quá hạn mức: nợ lâu hơn thế thì hạn mức có thể đã được nâng trong
	// lúc chờ, nên bảo người gửi hỏi lại sau một phút.
	maxQuotaRetry = time.Minute
	// ackTimeout là hạn chờ Kafka xác nhận cả lô, tính từ lúc giao. Quá hạn là 503: lô có thể đã
	// hoặc chưa được ghi, và nguồn gửi lại cùng mã lô.
	ackTimeout = 10 * time.Second
	// bodyGrace là khoảng mà thân đang đọc dở còn được đọc tiếp sau khi cổng bắt đầu đóng. Cộng ackTimeout vẫn dưới
	// httpDrain, nên lô của thân tới kịp được chờ Kafka như mọi lô khác.
	bodyGrace = 3 * time.Second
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

// httpDoor là cổng HTTP của ingest (LLD 03 mục 3.8, LLD 10 mục 3.8): lõi chung của mọi giao thức (protocol). Nó xác
// thực, giữ chỗ, đọc, giải nén, tách, giao cho Kafka, chờ xác nhận rồi mới trả 200. Đây là biên tin cậy B1: mọi byte
// vào đều do người lạ gửi. An toàn khi dùng đồng thời.
type httpDoor struct {
	log       *slog.Logger
	install   uuid.UUID
	gatewayID string
	dir       identity.Directory
	pub       *publish.Publisher
	queue     queue
	// quota giữ hạn mức byte của từng nguồn, hits đếm lần chạm cho sự cố và trang nguồn (ADR-0068).
	quota *quota.Table
	hits  *quotaHits
	m     metrics
	// stop bị huỷ khi cổng bắt đầu đóng: thân đang đọc dở chỉ còn bodyGrace. Context nằm trong struct vì
	// nó là vòng đời của cả cổng, không phải của một yêu cầu.
	stop context.Context //nolint:containedctx // xem trên
	// fail dừng cả cổng khi ingest.raw bị tạo lại, như cửa syslog.
	fail context.CancelCauseFunc
	// inflating được gọi sau khi đã giữ chỗ cho một thân nén và trước khi giải nó. Chỉ bài thử đặt, để giữ nhiều lô
	// cùng đứng ở bước đó; mã sản phẩm để nil.
	inflating func()
}

// ServeHTTP xử lý một yêu cầu rồi ghi câu trả lời, một dòng log và số đo.
func (d *httpDoor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	p := protocolFor(r.URL.Path)
	out := d.handle(w, r, p)
	d.respond(w, r, p, out, time.Since(start))
}

// handle đi qua các bước của LLD 10 mục 3.8 theo đúng thứ tự: cái rẻ và cái chặn kẻ lạ làm trước. Xác thực đứng đầu,
// nên người không có token không làm máy chủ cấp bộ nhớ cho thân, cũng không biết được đường dẫn nào tồn tại.
func (d *httpDoor) handle(w http.ResponseWriter, r *http.Request, p protocol) outcome {
	var out outcome
	if h, ok := p.(healthProtocol); ok && h.isHealthCheck(r) {
		return d.health(out)
	}
	sum, ref := p.token(r)
	if ref != nil {
		d.m.authRejected.WithLabelValues(doorHTTP, reasonMalformed).Inc()
		ref.cause = errors.New(reasonMalformed)
		return out.refused(ref)
	}
	source, out, ok := d.identify(out, sum)
	if !ok {
		return out
	}
	out.source = source
	if ref := p.check(r); ref != nil {
		return out.refused(ref)
	}
	compressed, ref := gzipEncoded(r.Header)
	if ref != nil {
		return out.refused(ref)
	}
	batch, given, ok := batchID(r)
	if !ok {
		return out.refused(refuse(kindBadBatchID))
	}
	out.batch, out.keyless = batch, !given
	if r.ContentLength > maxBodyBytes {
		return out.refused(refuse(kindBodyTooLarge))
	}

	// Hỏi hạn mức SAU khi biết nguồn và TRƯỚC khi giữ chỗ hay đọc thân: nguồn gửi gấp 20 lần thì phần vượt chỉ tốn máy
	// này một header (T-03). Chưa biết lô nở ra bao nhiêu byte nên ở đây chỉ hỏi; lấy ở charge.
	if wait := d.quota.Check(source, quota.HTTP); wait > 0 {
		d.hits.add(source, hitHTTP, 1, 0)
		out = out.refused(&refusal{kind: kindOverQuota, detail: "This source sends faster than its limit. The batch was not read; send it again later."})
		out.retry = int(math.Ceil(min(wait, maxQuotaRetry).Seconds()))
		return out
	}

	// Giữ chỗ TRƯỚC khi đọc. Không khai độ dài thì giữ cho trường hợp xấu nhất.
	reserved := r.ContentLength
	if reserved < 0 {
		reserved = maxBodyBytes
	}
	hold, err := d.pub.Admit(source, reserved)
	if err != nil {
		return out.refused(holdRefusal(err))
	}
	defer hold.Close()
	// Hỏi hàng đợi SAU khi giữ chỗ và TRƯỚC khi đọc thân. Chỗ vừa giữ đã nằm trong con số mà Open xét, nên
	// nhiều yêu cầu tới cùng lúc không cùng lọt qua một khe; và lô sẽ bị trả lại thì không tốn băng thông
	// nào. Đã qua đây thì lô được đi tới cùng, dù hàng đợi đầy lên trong lúc thân còn đang tới: phần của nó
	// đã được tính cho mọi người hỏi sau.
	if ok, why := d.queue.Open(); !ok {
		out = out.unavailable(errors.New(why))
		out.detail, out.retry = "The queue is nearly full, so siem-go has stopped accepting for now. This batch was not read; send it again later.", retryWhenFull
		return out
	}
	body, ref := d.readBody(w, r)
	if ref != nil {
		d.charge(source, 0, ref)
		return out.refused(ref)
	}
	// Thân nén không byte nào không phải một luồng gzip hỏng: nó là lô rỗng, để giao thức trả lời như lô rỗng.
	if compressed && len(body) > 0 {
		packed := len(body)
		if body, ref = d.decompress(hold, reserved, body); ref != nil {
			d.charge(source, packed, ref)
			return out.refused(ref)
		}
	}
	d.charge(source, len(body), nil)
	out = d.publish(r, p, out, sum, hold, body)
	// 503 là siem-go không nhận được: trả lại, để lúc Kafka sống lại người gửi đúng luật không nhận 429 cho những lô đã
	// bị từ chối. Client bỏ đi giữa chừng thì KHÔNG trả lại dù trên dây cũng là 503: lô đã giao cho Kafka, và nguồn nào
	// đóng kết nối sớm ở mỗi lô sẽ gửi được vô hạn.
	if (out.kind == kindUnavailable || out.kind == kindSourceBusy) && !out.gone {
		d.quota.Take(source, quota.HTTP, -len(body))
	}
	return out
}

// charge lấy khỏi hạn mức của nguồn phần việc mà một thân đã bắt máy làm (LLD 15b mục 3.5). ref nil là thân đọc được:
// size byte sau giải nén. Thân quá to thì tính cả trần, vì máy đã đọc hay giải nén chừng ấy rồi mới biết: gửi bom nén
// không được rẻ hơn gửi log thật. Thân gzip hỏng tính size byte trên dây. Lỗi khác (hết chỗ, thân tới dở) không tính:
// chưa có lô nào.
func (d *httpDoor) charge(source string, size int, ref *refusal) {
	switch {
	case ref == nil || ref.kind == kindCorruptGzip:
	case ref.kind == kindBodyTooLarge:
		size = maxBodyBytes
	default:
		return
	}
	d.quota.Take(source, quota.HTTP, size)
}

// health trả lời một lần hỏi sức khoẻ của bộ cân bằng tải (LLD 10 mục 3.9): khoẻ khi cửa đang nhận được, tức có bảng
// nguồn (dù cũ, INV-15), hàng đợi còn mở và cửa không đang tắt. Không giữ chỗ và không đọc thân.
func (d *httpDoor) health(out outcome) outcome {
	out.kind = kindHealthy
	if ok, why := d.queue.Open(); !ok {
		out.kind, out.cause = kindUnhealthy, errors.New(why)
	}
	if !d.dir.Loaded() || d.stop.Err() != nil {
		out.kind = kindUnhealthy
	}
	return out
}

// decompress giải nén body trong chỗ đã giữ (ADR-0029, T-23): giữ đủ cho thân lớn nhất TRƯỚC khi cấp byte nào, giải,
// rồi trả ngay phần thừa. reserved là chỗ đã giữ cho thân nén; thân nén thành rác khi hàm trả, nên chỗ của nó cũng
// được trả. Còn giữ đúng dung lượng thật của thân đã giải.
func (d *httpDoor) decompress(hold *publish.Batch, reserved int64, body []byte) ([]byte, *refusal) {
	if err := hold.Grow(maxBodyBytes); err != nil {
		return nil, holdRefusal(err)
	}
	if d.inflating != nil {
		d.inflating()
	}
	out, err := inflate(body)
	switch {
	case errors.Is(err, errDecompressedTooLarge):
		return nil, refuse(kindBodyTooLarge)
	case err != nil:
		return nil, &refusal{kind: kindCorruptGzip, cause: err}
	}
	hold.Shrink(reserved + maxBodyBytes - int64(cap(out)))
	return out, nil
}

// publish tách thân đã đọc thành bản ghi, giao cả lô cho Kafka và chờ kết quả.
func (d *httpDoor) publish(r *http.Request, p protocol, out outcome, sum [32]byte, hold *publish.Batch, body []byte) outcome {
	items, ref := p.split(r, body, hold)
	if ref != nil {
		return out.refused(ref)
	}
	out.lines = items.n
	if err := hold.Grow(int64(items.n) * publish.LineOverhead); err != nil {
		return out.refused(holdRefusal(err))
	}
	// Hỏi lại sau khi đã đọc xong thân: client gửi chậm thì lần hỏi đầu đã cũ cả nửa phút, và token
	// có thể vừa bị thu hồi (INV-09). Cửa syslog cũng tra lại ở mỗi bản ghi.
	source, out, ok := d.identify(out, sum)
	if !ok {
		return out
	}
	if source != out.source {
		return out.refused(&refusal{kind: kindRejectedToken, cause: errors.New("token moved to another source")}) // không xảy ra với bảng hiện tại
	}

	// Nguồn của bản ghi chỉ đến từ token, không từ thân hay header nào khác (INV-03, T-01).
	conn := envelope.Conn{
		Install:   d.install,
		Auth:      ingestv1.SourceAuth_SOURCE_AUTH_TOKEN,
		SourceID:  source,
		Channel:   p.channel(),
		PeerAddr:  r.RemoteAddr,
		GatewayID: d.gatewayID,
	}
	receivedAt := time.Now()
	recs := make([]*ingestv1.RawRecord, items.n)
	for i := range recs {
		recs[i] = envelope.BuildItem(conn, out.batch, items.at(i), receivedAt)
		if recs[i].Truncated {
			out.truncated++
		}
	}
	if out.truncated > 0 {
		d.m.truncated.WithLabelValues(source, doorHTTP).Add(float64(out.truncated))
	}

	result := hold.Send(recs)
	// Đếm sau khi đã giao: chỉ lô đã tới Kafka mới bị nhân đôi khi gửi lại.
	count := BatchCount{Batches: 1}
	if out.keyless {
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
			return out.maybeWritten(err)
		}
		out.kind = kindAccepted
		return out
	case <-timeout.C:
		return out.maybeWritten(errors.New("kafka did not acknowledge in time"))
	case <-r.Context().Done():
		// Bản ghi vẫn đi tiếp tới Kafka. net/http huỷ context cả khi client chỉ đóng chiều gửi mà
		// còn đọc, nên VẪN phải ghi 503: trả về mà không ghi gì thì net/http tự gửi 200 rỗng cho
		// một lô chưa bền (INV-01).
		d.m.clientGone.Inc()
		out = out.maybeWritten(errors.New("client gone before kafka answered"))
		out.gone = true
		return out
	}
}

// identify tra token trong bảng nguồn. ok = false thì next là câu trả lời: chưa đủ dữ liệu để nói
// (Unsure) là 503, không bao giờ 401, vì bảng chưa có hay quá cũ là lỗi phía siem-go; còn lại là
// từ chối với cùng một câu cho mọi lý do, để không lộ token nào từng tồn tại.
func (d *httpDoor) identify(out outcome, sum [32]byte) (source string, next outcome, ok bool) {
	source, verdict := d.dir.Lookup(identity.KindToken, sum)
	switch verdict {
	case identity.Known:
		return source, out, true
	case identity.Unsure:
		d.m.authRejected.WithLabelValues(doorHTTP, verdict.String()).Inc()
		return "", out.unavailable(errors.New(verdict.String())), false
	case identity.Unknown, identity.Revoked, identity.Blocked:
	}
	d.m.authRejected.WithLabelValues(doorHTTP, verdict.String()).Inc()
	// Lý do chỉ đi vào log và metric.
	return "", out.refused(&refusal{kind: kindRejectedToken, cause: errors.New(verdict.String())}), false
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

// readBody đọc cả thân như nó đi trên dây, tối đa maxBodyBytes: thân nén cũng bị trần này.
//
// Khi cổng bắt đầu đóng, thân còn bodyGrace để tới đủ (LLD 15c mục 3.5). Kịp thì lô đi tiếp như thường và được trả 200; không kịp
// thì 503, để bên gửi nhỏ giọt không giữ tiến trình lại. Hạn đọc đó phải được gỡ trước khi chờ Kafka: net/http đọc thử kết nối
// trong lúc handler chạy, gặp hạn là tưởng client đã bỏ đi và huỷ context của yêu cầu.
func (d *httpDoor) readBody(w http.ResponseWriter, r *http.Request) ([]byte, *refusal) {
	rc := http.NewResponseController(w)
	// Lỗi của SetReadDeadline chỉ xảy ra khi w không hỗ trợ, như recorder của test.
	ran := make(chan struct{})
	stopWatch := context.AfterFunc(d.stop, func() {
		defer close(ran)
		_ = rc.SetReadDeadline(time.Now().Add(bodyGrace))
	})
	var body []byte
	var err error
	if r.ContentLength >= 0 {
		// Biết trước độ dài thì cấp đúng một lần; io.ReadAll lớn dần và có lúc giữ gấp đôi.
		body = make([]byte, r.ContentLength)
		_, err = io.ReadFull(r.Body, body)
	} else {
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	}
	stopping := !stopWatch()
	if stopping {
		// Hàm trên đã chạy hay đang chạy. Chờ nó xong rồi mới gỡ hạn: gỡ trước thì hạn đặt sau cùng vẫn còn đó.
		<-ran
		if err == nil {
			_ = rc.SetReadDeadline(time.Time{})
		}
	}
	var tooLarge *http.MaxBytesError
	switch {
	case err == nil:
		return body, nil
	case errors.As(err, &tooLarge):
		return nil, refuse(kindBodyTooLarge)
	case errors.Is(err, os.ErrDeadlineExceeded):
		if stopping {
			return nil, &refusal{kind: kindUnavailable, cause: errors.New("shutting down")}
		}
		return nil, refuse(kindTimeout)
	default:
		return nil, &refusal{kind: kindUnreadable, cause: err}
	}
}

// respond ghi câu trả lời, đếm và ghi một dòng log. Log có mã lô, nguồn và số dòng, đủ để tính lại
// event_id (T-24); không bao giờ có token, thân hay header Authorization. Lỗi ghi nghĩa là client
// đã đi, không còn gì để làm.
func (d *httpDoor) respond(w http.ResponseWriter, r *http.Request, p protocol, out outcome, elapsed time.Duration) {
	a := p.answer(r, out)
	d.m.requests.WithLabelValues(strconv.Itoa(out.recorded(a.status)), p.name()).Inc()
	d.m.seconds.Observe(elapsed.Seconds())
	d.logReply(r, p, out, a.status, elapsed)
	writeAnswer(w, out, a)
}

// writeAnswer ghi a lên w cùng các header mà mọi giao thức đều cần.
func writeAnswer(w http.ResponseWriter, out outcome, a answer) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	// Thân trả lời chép mã lô do client đặt: trình duyệt không được đoán kiểu.
	h.Set("X-Content-Type-Options", "nosniff")
	if out.retry > 0 {
		h.Set("Retry-After", strconv.Itoa(out.retry))
	}
	if out.authFailed() {
		h.Set("Connection", "close") // kẻ dò token phải mở kết nối mới cho mỗi lần thử
	}
	for name, value := range a.header {
		h.Set(name, value)
	}
	h.Set("Content-Type", a.contentType)
	w.WriteHeader(a.status)
	_, _ = w.Write(a.body) // chỉ lỗi khi client đã đi
}

// logReply ghi dòng log của một yêu cầu. Từ chối danh tính và Unsure ở DEBUG: kẻ dò token, hay mọi nguồn khi
// chưa có bảng, không được làm đầy đĩa; metric đủ để thấy.
func (d *httpDoor) logReply(r *http.Request, p protocol, out outcome, status int, elapsed time.Duration) {
	level := slog.LevelInfo
	// Hỏi sức khoẻ lặp mỗi vài giây, và nguồn quá hạn mức bị từ chối hàng nghìn lần mỗi phút, nên cũng ở DEBUG: lần chạm
	// đã có metric, số đếm trên trang nguồn và một sự cố.
	if out.authFailed() || out.kind == kindHealthy || out.kind == kindOverQuota || (out.source == "" && status == http.StatusServiceUnavailable) {
		level = slog.LevelDebug
	}
	attrs := []slog.Attr{
		slog.Int(logging.KeyStatus, out.recorded(status)),
		slog.Duration(logging.KeyDuration, elapsed),
		slog.String(logging.KeyAddr, r.RemoteAddr),
		slog.String(logging.KeyProtocol, p.name()),
	}
	if out.source != "" {
		attrs = append(attrs, slog.String(logging.KeySourceID, out.source))
	}
	if out.batch != "" {
		attrs = append(attrs, slog.String(logging.KeyBatch, out.batch), slog.Int(logging.KeyCount, out.lines))
	}
	if out.cause != nil {
		attrs = append(attrs, slog.Any(logging.KeyError, out.cause))
	}
	d.log.LogAttrs(r.Context(), level, "http ingest request", attrs...)
}
