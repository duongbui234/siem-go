package loggen

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// maxBatchLines là trần dòng một lô của cửa nhận (LLD 03 mục 5). Đặt cao hơn thì mọi lô đều
	// nhận 413, nên báo ngay lúc khởi động.
	maxBatchLines = 10_000
	// maxBackoff là khoảng chờ dài nhất giữa hai lần thử khi mất kết nối (1, 2, 4… 30 giây).
	maxBackoff = 30 * time.Second
	// giveUpAfter là hạn của một lần giao lô: từng đó thời gian chưa được 200 thì dừng cả lượt
	// chạy. Đủ dài để qua một đợt khởi động lại hay Kafka nghẽn, đủ ngắn để không treo cả đêm.
	giveUpAfter = 15 * time.Minute
	// maxReplyBytes là số byte tối đa đọc của một câu trả lời. Câu trả lời thật dưới 1 KiB; trần
	// này để một địa chỉ sai (trỏ vào máy chủ khác) không làm loggen ôm cả thân lớn.
	maxReplyBytes = 64 << 10
)

// HTTPConfig cấu hình HTTPSender.
type HTTPConfig struct {
	// URL là đường dẫn đầy đủ của cửa nhận, ví dụ "https://127.0.0.1:8444/ingest". http chỉ được
	// phép tới máy cục bộ, vì token đi trong header.
	URL string
	// TokenFile là tệp chứa token của nguồn. Không nhận token qua cờ: cờ dòng lệnh hiện trong
	// danh sách tiến trình và lịch sử shell.
	TokenFile string
	// CAFile là CA PEM duy nhất được tin cho chứng chỉ máy chủ; rỗng thì dùng CA của hệ điều hành.
	CAFile string
	// Batch là số dòng tối đa của một lô, 1 tới 10.000.
	Batch int
	// Clients là số lô được gửi cùng lúc, ít nhất 1.
	Clients int
	// Resend là tổng số lần gửi mỗi lô, ít nhất 1. Lớn hơn 1 để thử rằng gửi lại không nhân đôi.
	Resend int
	// Timeout là hạn một lần gửi, gồm cả chờ câu trả lời.
	Timeout time.Duration
	// Logger ghi mỗi lần phải thử lại; nil là không ghi. Không bao giờ có token hay nội dung log.
	Logger *slog.Logger
	// Ledger nhận mỗi lô đã được 200, và được Sync trước khi goroutine đó gửi lô kế; nil là không ghi.
	Ledger Ledger
	// Transport thay mạng thật trong test; nil là kết nối TCP/TLS thật.
	Transport http.RoundTripper
}

// HTTPStats là kết quả của một lượt gửi. Phần Stats chỉ đếm bản ghi thuộc lô đã nhận 200.
type HTTPStats struct {
	Stats
	Batches  int // số lô đã nhận 200 ít nhất một lần
	Requests int // số yêu cầu HTTP đã gửi
	Retries  int // số yêu cầu phải làm lại vì 429, 5xx hay mất kết nối
}

// errNotAccepted là lý do huỷ khi một lô quá giveUpAfter mà chưa được 200. Nó bọc
// context.DeadlineExceeded để errors.Is của người gọi vẫn đúng.
var errNotAccepted = fmt.Errorf("no 200 after %v: %w", giveUpAfter, context.DeadlineExceeded)

// RejectedError là câu trả lời làm loggen dừng: gửi lại cùng lô không đổi được gì (token sai,
// thân quá lớn, sai địa chỉ).
type RejectedError struct {
	Status int
	// Type là trường "type" của problem+json; rỗng khi thân không phải dạng đó.
	Type string
}

// Error nêu mã và type, đủ để tra bảng lỗi của cửa nhận.
func (e *RejectedError) Error() string {
	return fmt.Sprintf("server rejected the batch: status %d, type %q", e.Status, e.Type)
}

// HTTPSender gửi log tới POST /ingest theo lô. Mỗi lô có một Idempotency-Key và một thân cố định:
// mọi lần thử lại gửi đúng mã đó và đúng các byte đó, nên cửa nhận tính ra cùng event_id và không
// sự kiện nào bị đếm hai lần (INV-11). Tạo bằng NewHTTPSender.
type HTTPSender struct {
	url    string
	token  string
	client *http.Client
	log    *slog.Logger
	ledger Ledger // nil = không ghi sổ

	batch, clients, resend int
}

// NewHTTPSender kiểm cấu hình, đọc token và CA. Mọi lỗi cấu hình trả về ở đây, trước khi sinh bản
// ghi nào hay mở kết nối nào.
func NewHTTPSender(cfg HTTPConfig) (*HTTPSender, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse url: %w", err)
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https":
		return nil, fmt.Errorf("url %q must start with http:// or https://", cfg.URL)
	case u.Host == "":
		return nil, fmt.Errorf("url %q has no host", cfg.URL)
	case u.User != nil:
		return nil, errors.New("url must not carry a user or password")
	case u.Scheme == "http" && !isLoopback(u.Hostname()):
		return nil, fmt.Errorf("refusing to send the token over plain http to %q: use https", u.Host)
	case u.Scheme == "http" && cfg.CAFile != "":
		return nil, errors.New("a CA file only makes sense with an https url")
	case cfg.Batch < 1 || cfg.Batch > maxBatchLines:
		return nil, fmt.Errorf("batch must be 1 to %d, got %d", maxBatchLines, cfg.Batch)
	case cfg.Clients < 1:
		return nil, fmt.Errorf("clients must be >= 1, got %d", cfg.Clients)
	case cfg.Resend < 1:
		return nil, fmt.Errorf("resend must be >= 1, got %d", cfg.Resend)
	case cfg.Timeout <= 0:
		return nil, fmt.Errorf("timeout must be > 0, got %v", cfg.Timeout)
	}
	token, err := readToken(cfg.TokenFile)
	if err != nil {
		return nil, err
	}
	transport := cfg.Transport
	if transport == nil {
		if transport, err = newTransport(cfg.CAFile, cfg.Clients); err != nil {
			return nil, err
		}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &HTTPSender{
		url:   cfg.URL,
		token: token,
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.Timeout,
			// Không đi theo chuyển hướng: 301 và 302 đổi POST thành GET, mất cả lô mà vẫn có thể
			// nhận 200 của một trang khác. Trả nguyên câu trả lời 3xx để dừng với lỗi.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:     log,
		ledger:  cfg.Ledger,
		batch:   cfg.Batch,
		clients: cfg.Clients,
		resend:  cfg.Resend,
	}, nil
}

// isLoopback cho biết host của URL có phải máy cục bộ không: "localhost" hay một IP loopback.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// readToken đọc token từ tệp, bỏ khoảng trắng hai đầu. Lỗi không bao giờ chép nội dung tệp: trỏ
// nhầm vào một tệp bí mật khác thì nội dung cũng không lên màn hình.
func readToken(path string) (string, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: người chạy công cụ chọn tệp
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" || strings.ContainsFunc(token, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsGraphic(c) || c == ' ' }) {
		return "", fmt.Errorf("token file %s must hold exactly one token", path)
	}
	return token, nil
}

// newTransport dựng phần kết nối: giữ lại mỗi goroutine gửi một kết nối rảnh và, khi có caFile,
// chỉ tin CA trong tệp đó.
func newTransport(caFile string, clients int) (*http.Transport, error) {
	// Clone giữ các mặc định tốt của thư viện chuẩn (hạn bắt tay, proxy từ biến môi trường).
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("http.DefaultTransport has been replaced")
	}
	t = t.Clone()
	// Mặc định chỉ giữ 2 kết nối rảnh cho một máy chủ. Với 8 goroutine gửi, kết nối trả về sau đó
	// bị đóng rồi phải bắt tay TCP và TLS lại: đo với 400 lô là khoảng 170 kết nối.
	t.MaxIdleConnsPerHost = clients
	t.MaxIdleConns = max(t.MaxIdleConns, clients)
	// Trần tổng số kết nối: không có nó, lúc khởi động Transport quay số thêm trong khi một kết nối
	// sắp rảnh, ra 9 tới 29 kết nối cho 8 goroutine.
	t.MaxConnsPerHost = clients
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // G304: người chạy công cụ chọn tệp
		if err != nil {
			return nil, fmt.Errorf("read CA %s: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("read CA %s: no PEM certificate found", caFile)
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return t, nil
}

// httpBatch là một lô đang gom hay đang gửi. Sau khi rời bộ gom thì id và body không đổi nữa.
type httpBatch struct {
	id      string
	body    []byte   // các bản ghi đã mã hoá, mỗi bản ghi kết thúc bằng '\n'
	records []Record // giữ lại để đếm và ghi đáp án khi lô được nhận
}

// add mã hoá r vào cuối thân. Message không bao giờ chứa '\n', nên một bản ghi là một dòng.
func (b *httpBatch) add(enc Encoder, r Record) {
	b.body = append(enc.Encode(b.body, r), '\n')
	b.records = append(b.records, r)
}

// tally là chỗ chung của các goroutine gửi: số đếm, tệp đáp án và sổ.
type tally struct {
	// mu bảo vệ các trường dưới
	mu     sync.Mutex
	st     HTTPStats
	truth  *json.Encoder // nil = không ghi đáp án
	ledger Ledger        // nil = không ghi sổ
}

// request đếm một yêu cầu sắp gửi.
func (l *tally) request() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.st.Requests++
}

// retry đếm một lần phải gửi lại.
func (l *tally) retry() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.st.Retries++
}

// acked ghi một lô vừa nhận 200 lần đầu: vào sổ (nếu có), đếm, rồi ghi vào tệp đáp án từng bản ghi tấn
// công và một dòng số dòng của lô. Chỉ lúc này dữ liệu mới bền, nên tệp đáp án không bao giờ hứa nhiều hơn
// siem-go đã hứa (INV-01).
func (l *tally) acked(b *httpBatch) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ledger != nil {
		// Trước mọi thứ khác: phần còn lại của hàm này là để đếm, còn sổ là lời hứa sẽ bị đem ra so. Giữ khoá
		// trong lúc Sync nên các goroutine khác chờ; bài cắt điện chạy 200 EPS, không phải bài đo tải.
		if err := appendEntry(l.ledger, b); err != nil {
			return err
		}
	}
	l.st.Batches++
	for _, r := range b.records {
		l.st.add(r)
		if r.Scenario != "" && l.truth != nil {
			if err := l.truth.Encode(truthLine(r)); err != nil {
				return fmt.Errorf("write ground truth: %w", err)
			}
		}
	}
	if l.truth == nil {
		return nil
	}
	line := struct {
		Batch string `json:"batch"`
		Lines int    `json:"accepted_lines"`
	}{b.id, len(b.records)}
	if err := l.truth.Encode(line); err != nil {
		return fmt.Errorf("write ground truth: %w", err)
	}
	return nil
}

// Send đọc `in` tới khi kênh đóng, gom thành lô và gửi bằng nhiều goroutine. Một lô đi khi đủ
// Batch dòng, hoặc 200 ms sau dòng đầu tiên, để tốc độ thấp không làm log nằm chờ.
//
// Trả về khi mọi lô đã được 200 đủ Resend lần, hoặc ngay khi một lô hỏng hẳn (bị từ chối, quá 15
// phút) hay ctx bị huỷ; khi đó lỗi nêu số lô chưa được 200. Lúc trả về không còn goroutine nào
// của Send chạy. Như Stream, người gọi phải đọc cạn `in` sau một lỗi để bên sinh thoát.
func (s *HTTPSender) Send(ctx context.Context, truth io.Writer, enc Encoder, in <-chan Record) (HTTPStats, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	book := &tally{st: HTTPStats{Stats: newStats()}, ledger: s.ledger}
	if truth != nil {
		book.truth = json.NewEncoder(truth)
	}

	// Kênh không đệm: bộ gom chỉ lấy thêm khi có goroutine rảnh, nên cửa nhận chậm thì bên sinh
	// chậm theo (backpressure) và bộ nhớ không phình.
	work := make(chan *httpBatch)
	var wg sync.WaitGroup
	for range s.clients {
		wg.Go(func() {
			for b := range work {
				if err := s.deliver(ctx, b, book); err != nil {
					cancel(err) // chỉ nguyên nhân đầu tiên được giữ; các goroutine khác dừng theo
				}
			}
		})
	}

	var formed, formedLines int
	cur := &httpBatch{}
	wait := time.NewTimer(flushEvery)
	wait.Stop() // chỉ chạy khi lô đang gom có dòng đầu tiên
	defer wait.Stop()
	flush := func() {
		if len(cur.records) == 0 {
			return
		}
		b := cur
		cur = &httpBatch{}
		// NewV7 chỉ lỗi khi crypto/rand hỏng, mà khi đó Go đã dừng tiến trình.
		b.id = uuid.Must(uuid.NewV7()).String()
		formed++
		formedLines += len(b.records)
		select {
		case work <- b:
		case <-ctx.Done(): // lô này không đi nữa nhưng đã được đếm là chưa nhận
		}
	}

gather:
	for {
		select {
		case <-ctx.Done():
			break gather
		case r, ok := <-in:
			if !ok {
				break gather
			}
			if len(cur.records) == 0 {
				wait.Reset(flushEvery)
			}
			cur.add(enc, r)
			if len(cur.records) == s.batch {
				flush()
			}
		case <-wait.C:
			flush()
		}
	}
	flush()
	close(work)
	wg.Wait()

	// Mọi goroutine đã thoát, nên đọc book không cần khoá.
	if err := context.Cause(ctx); err != nil {
		return book.st, fmt.Errorf("%d batch(es), %d line(s) not acknowledged: %w",
			formed-book.st.Batches, formedLines-book.st.Total, err)
	}
	return book.st, nil
}

// deliver gửi b cho đủ Resend lần được 200. Lô được ghi sổ sau lần 200 đầu tiên: các lần sau chỉ
// để thử chống trùng, hỏng cũng không làm dữ liệu kém bền đi.
func (s *HTTPSender) deliver(ctx context.Context, b *httpBatch, book *tally) error {
	for i := range s.resend {
		if err := s.post(ctx, b, book); err != nil {
			return err
		}
		if i == 0 {
			if err := book.acked(b); err != nil {
				return err
			}
		}
	}
	return nil
}

// post gửi b cho tới khi được 200 một lần. 429 và 5xx thì chờ theo Retry-After, mất kết nối thì
// chờ 1, 2, 4… tối đa 30 giây, rồi gửi lại cùng mã lô và cùng byte. Câu trả lời khác là
// RejectedError. Quá giveUpAfter thì bỏ.
func (s *HTTPSender) post(ctx context.Context, b *httpBatch, book *tally) error {
	ctx, cancel := context.WithTimeoutCause(ctx, giveUpAfter, errNotAccepted)
	defer cancel()
	backoff := time.Second
	var last error // lỗi của lần thử gần nhất; nil là chưa thử lần nào
	for {
		// Một đường thoát duy nhất cho hết hạn và bị huỷ: lô khác đã hỏng hẳn, người gọi huỷ, hay
		// quá 15 phút. Kèm lỗi của lần thử cuối, thứ người chạy cần để biết vì sao không gửi được.
		if err := context.Cause(ctx); err != nil {
			if last != nil {
				return fmt.Errorf("%w, last attempt: %w", err, last)
			}
			return err
		}
		if last != nil {
			book.retry()
		}
		book.request()
		out := s.attempt(ctx, b)
		if out.err == nil {
			return nil
		}
		if out.fatal {
			return out.err
		}
		last = out.err
		wait := out.retryAfter
		if wait == 0 {
			wait, backoff = backoff, min(2*backoff, maxBackoff)
		}
		if ctx.Err() == nil {
			s.log.WarnContext(ctx, "batch not accepted, will retry", logging.KeyBatch, b.id,
				logging.KeyStatus, out.status, logging.KeyRetryIn, wait, logging.KeyError, out.err)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}

// outcome là kết quả một lần gửi.
type outcome struct {
	err        error         // nil là đã nhận 200
	fatal      bool          // true: gửi lại cũng vô ích
	status     int           // mã HTTP; 0 khi không có câu trả lời
	retryAfter time.Duration // khoảng chờ máy chủ yêu cầu; 0 là tự giãn cách
}

// attempt gửi đúng một yêu cầu cho b và phân loại câu trả lời.
func (s *HTTPSender) attempt(ctx context.Context, b *httpBatch) outcome {
	// bytes.NewReader trên cùng một slice: mỗi lần thử đọc lại từ byte đầu.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b.body))
	if err != nil {
		return outcome{err: err, fatal: true}
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Idempotency-Key", b.id)

	resp, err := s.client.Do(req)
	if err != nil {
		return outcome{err: err, fatal: permanent(err)}
	}
	// Đọc hết rồi đóng thì kết nối được dùng lại cho lô sau.
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	_ = resp.Body.Close()

	out := outcome{status: resp.StatusCode}
	switch {
	case resp.StatusCode == http.StatusOK:
		if readErr != nil {
			out.err = fmt.Errorf("read the 200 reply: %w", readErr) // chưa chắc đã bền: gửi lại
			return out
		}
		var ok struct {
			Accepted int `json:"accepted"`
		}
		// Kiểm cả số dòng: một máy chủ khác trả 200 không được tính là đã bền.
		if err := json.Unmarshal(body, &ok); err != nil || ok.Accepted != len(b.records) {
			out.err = fmt.Errorf("status 200 but the reply does not accept %d line(s): is the url a siem-go ingest door?", len(b.records))
			out.fatal = true
		}
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError:
		// 5xx khác 503 (proxy trả 502, 504) cũng là "không biết đã ghi chưa": gửi lại cùng mã lô
		// thì an toàn.
		out.err = fmt.Errorf("status %d", resp.StatusCode)
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			out.retryAfter = time.Duration(min(secs, int(giveUpAfter/time.Second))) * time.Second
		}
	default:
		var problem struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(body, &problem) // thân không phải problem+json thì Type để rỗng
		out.err, out.fatal = &RejectedError{Status: resp.StatusCode, Type: problem.Type}, true
	}
	return out
}

// permanent cho biết lỗi kết nối nào chờ bao lâu cũng không hết: chứng chỉ máy chủ không kiểm
// được (sai CA), hay url https trỏ vào cổng không chạy TLS. Không nhận ra hai loại này thì loggen
// thử lại 15 phút rồi mới nói.
func permanent(err error) bool {
	var cert *tls.CertificateVerificationError
	return errors.As(err, &cert) || errors.Is(err, http.ErrSchemeMismatch)
}
