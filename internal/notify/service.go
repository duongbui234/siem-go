package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/textproto"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

const (
	// lookEvery là nhịp tìm tin mới. Tin tới người nhận trong vài giây, và một câu hỏi nhỏ mỗi năm giây không đáng gì với PostgreSQL.
	lookEvery = 5 * time.Second
	// sendTimeout là hạn của một lần gửi, từ lúc nối tới lúc bên nhận nói đã nhận.
	sendTimeout = 20 * time.Second
	// holdFor là quãng một tin bị giữ riêng cho người đang gửi nó. Phải dài hơn sendTimeout: ngắn hơn thì bản jobs khác nhặt nó lên trong lúc bản này còn đang gửi. Chết giữa chừng thì sau quãng này tin được gửi lại.
	holdFor = time.Minute
	// Kênh hỏng thì lùi 10 giây, gấp đôi mỗi lần, tới 15 phút. Không bao giờ thôi thử.
	firstRetry = 10 * time.Second
	lastRetry  = 15 * time.Minute

	// redAfter là số lần hỏng liên tiếp mà từ đó kênh là đỏ: các kênh khác nhận thay.
	redAfter = 3
	// digestFrom là số tin chờ mà quá đó thì gom thành một.
	digestFrom = 20
	// maxDigest là số tin tối đa gom trong một lần.
	maxDigest = 5000

	// outageAfter là lúc PostgreSQL chết đã quá lâu: từ đó là một dòng ERROR, một lần cho mỗi sự cố.
	outageAfter = 5 * time.Minute
)

// errSealed là lỗi khi không mở được bí mật của kênh: sai khoá bản cài, hay dòng trong bảng đã bị sửa.
var errSealed = errors.New("channel secret cannot be opened")

const (
	// dueChannels trả các kênh có tin tới hạn. Kênh đang lùi thì không: thử lại theo từng tin thì hai mươi tin đang chờ là hai mươi lần gõ sai mật khẩu mỗi lượt, và nhà cung cấp thư khoá hộp thư.
	dueChannels = `WHERE enabled AND coalesce(retry_at <= now(), true) AND EXISTS (
    SELECT FROM siem.outbox AS o WHERE o.channel_id = notify_channels.id AND o.sent_at IS NULL AND o.dropped_at IS NULL AND o.next_attempt_at <= now()) ORDER BY name`

	// claim nhận một tin và đẩy lần thử kế đi trước khi gửi; quá $3 tin đang chờ thì nhận tất cả, để gom thành một. SKIP LOCKED để hai bản jobs không chờ nhau và không cùng nhận một tin. Tin thử đứng đầu và không bao giờ bị gom: có người đang chờ nó.
	claim = `WITH backlog AS (
    SELECT count(*) > $3 AS many FROM siem.outbox WHERE channel_id = $1 AND kind <> 'test' AND sent_at IS NULL AND dropped_at IS NULL
), test AS (
    SELECT id FROM siem.outbox WHERE channel_id = $1 AND kind = 'test' AND sent_at IS NULL AND dropped_at IS NULL AND next_attempt_at <= now()
    ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED
), due AS (
    SELECT id FROM siem.outbox WHERE channel_id = $1 AND kind <> 'test' AND sent_at IS NULL AND dropped_at IS NULL AND next_attempt_at <= now() AND NOT EXISTS (SELECT FROM test)
    ORDER BY next_attempt_at, created_at LIMIT (SELECT CASE WHEN many THEN $4::bigint ELSE 1 END FROM backlog) FOR UPDATE SKIP LOCKED
)
UPDATE siem.outbox AS o SET attempts = o.attempts + 1, next_attempt_at = now() + $2::interval
FROM (SELECT id FROM test UNION ALL SELECT id FROM due) AS picked WHERE o.id = picked.id
RETURNING o.id, o.kind, o.payload, o.created_at, o.attempts, o.next_attempt_at, coalesce((SELECT time_zone FROM siem.install), '')`

	// Giao dịch nào đụng cả kênh lẫn tin của nó đều khoá dòng kênh trước (Update, Retry, Test, và hai hàm delivered, failed ở dưới). Hai bên khoá ngược nhau thì chờ nhau, PostgreSQL giết một bên, và bên bị giết có khi là câu ghi "đã gửi".
	markOK      = `UPDATE siem.notify_channels SET failures = 0, retry_at = NULL, last_ok_at = now(), last_error = NULL WHERE id = $1`
	markSent    = `UPDATE siem.outbox SET sent_at = now(), last_error = NULL WHERE id = ANY ($1)`
	lockChannel = `SELECT FROM siem.notify_channels WHERE id = $1 FOR NO KEY UPDATE`

	// putBack chỉ sửa tin còn đúng mốc giữ $3 mà claim đã ghi. Mốc khác đi là đã có người gọi kênh dậy trong lúc tin đang bay.
	putBack = `UPDATE siem.outbox SET next_attempt_at = now() + $2::interval, last_error = $4 WHERE id = ANY ($1) AND next_attempt_at = $3`
	// markBad: $4 là bên nhận đã nói rõ là không (sai mật khẩu, kênh bị xoá). Khi đó thử thêm hai lần nữa không cho biết gì hơn, nên kênh đỏ ngay. Có tin thử chưa ai đụng tới thì không ghi gì: Test gọi kênh dậy mà không sửa tin nào khác, và người gõ nó đang chờ.
	markBad = `UPDATE siem.notify_channels SET failures = CASE WHEN $4 THEN greatest(failures + 1, $5) ELSE failures + 1 END, retry_at = now() + $2::interval, last_error = $3
WHERE id = $1 AND NOT EXISTS (SELECT FROM siem.outbox WHERE channel_id = $1 AND kind = 'test' AND attempts = 0 AND sent_at IS NULL AND dropped_at IS NULL)`
	// handOver chép mọi tin mà một kênh đỏ còn nợ sang các kênh còn tốt, bỏ qua mức và loại mà các kênh đó chọn. Chạy ở mỗi lần kênh đỏ hỏng thêm, nên tin tới lúc nó đang đỏ cũng được chép; khoá duy nhất của outbox bỏ bản đã có.
	handOver = `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
SELECT c.id, o.kind, o.ref_id, o.payload FROM siem.outbox AS o JOIN siem.notify_channels AS red ON red.id = o.channel_id CROSS JOIN siem.notify_channels AS c
WHERE red.id = $1 AND red.failures >= $2 AND o.kind <> 'test' AND o.sent_at IS NULL AND o.dropped_at IS NULL AND c.enabled AND c.id <> red.id AND c.failures < $2
ON CONFLICT DO NOTHING`

	waiting = `SELECT c.name, count(o.id), coalesce(extract(epoch FROM now() - min(o.created_at)), 0)::float8
FROM siem.notify_channels AS c LEFT JOIN siem.outbox AS o ON o.channel_id = c.id AND o.sent_at IS NULL AND o.dropped_at IS NULL
WHERE c.enabled GROUP BY c.name`
)

// Config là những gì một Service cần.
type Config struct {
	DB  DB             // đăng nhập bằng siem_app
	Key *secretbox.Key // khoá của bản cài; nil là chưa có, và khi đó không kênh nào gửi được
	Out Outside        // egress.Client: mọi kết nối ra ngoài đi qua phép chặn địa chỉ nội bộ
	Log *slog.Logger
	// Roots thay CA của hệ điều hành cho kênh email; Telegram thay địa chỉ của Bot API. Chỉ test đặt.
	Roots    *x509.CertPool
	Telegram string
}

// Outside là cửa ra ngoài.
type Outside interface {
	dialer
	doer
}

// Service gửi các tin đang chờ. Nhiều bản jobs cùng chạy được.
type Service struct {
	cfg     Config
	email   emailer
	web     webSender
	sent    *prometheus.CounterVec
	waiting *prometheus.GaugeVec
	oldest  *prometheus.GaugeVec

	outage *errclass.OutageTracker // PostgreSQL, không phải các kênh

	mu   sync.Mutex
	busy map[uuid.UUID]bool // kênh đang có goroutine gửi
	wg   sync.WaitGroup
}

// New đăng ký số đo và trả Service; chưa gửi gì.
func New(cfg Config, reg prometheus.Registerer) (*Service, error) {
	s := &Service{
		cfg: cfg, email: emailer{cfg.Out, cfg.Roots}, web: webSender{cfg.Out, cmp.Or(cfg.Telegram, telegramAPI)}, busy: map[uuid.UUID]bool{},
		outage: errclass.NewOutageTracker(outageAfter),
		sent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_notify_total", Help: "Attempts to send a message, by channel and result (ok, error).",
		}, []string{"channel", "result"}),
		waiting: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_outbox_waiting", Help: "Messages waiting to be sent, by channel.",
		}, []string{"channel"}),
		oldest: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_outbox_oldest_seconds", Help: "Age of the oldest message waiting to be sent, by channel; 0 when none waits.",
		}, []string{"channel"}),
	}
	if err := errors.Join(reg.Register(s.sent), reg.Register(s.waiting), reg.Register(s.oldest)); err != nil {
		return nil, fmt.Errorf("register notification metrics: %w", err)
	}
	return s, nil
}

// Run gửi tin tới khi ctx huỷ, rồi chờ các lần gửi đang dở thôi hẳn. Mỗi kênh có tin là một goroutine riêng, nên một máy chủ thư đang treo không giữ tin của kênh khác. PostgreSQL chết thì thử lại ở nhịp sau: tin còn nguyên trong bảng.
func (s *Service) Run(ctx context.Context) error {
	defer s.wg.Wait()
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		err := s.look(ctx)
		if ctx.Err() != nil {
			return nil
		}
		s.store(ctx, err)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// store log PostgreSQL có trả lời hay không, theo sự cố chứ không theo từng lần (quy-tac-code mục 4). Tách khỏi lỗi của kênh: hai chuyện khác nhau, và sửa ở hai nơi khác nhau. Dùng được từ nhiều goroutine.
func (s *Service) store(ctx context.Context, err error) {
	if err == nil {
		if o, was := s.outage.Recovered(time.Now()); was {
			s.cfg.Log.InfoContext(ctx, "message store is back", logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
		}
		return
	}
	o := s.outage.Failed(time.Now())
	log := s.cfg.Log.With(logging.KeyError, err, logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration, logging.KeyRetryIn, lookEvery)
	if o.Prolonged {
		log.ErrorContext(ctx, "message store unavailable for too long, nobody is being told anything")
		return
	}
	log.WarnContext(ctx, "message store unavailable, retrying")
}

// look bật một goroutine cho mỗi kênh có tin tới hạn mà chưa có ai gửi, rồi đọc lại số đo.
func (s *Service) look(ctx context.Context) error {
	due, err := channels(ctx, s.cfg.DB, true, dueChannels)
	if err != nil {
		return err
	}
	for _, c := range due {
		s.mu.Lock()
		free := !s.busy[c.ID]
		s.busy[c.ID] = true
		s.mu.Unlock()
		if !free {
			continue
		}
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.busy, c.ID)
				s.mu.Unlock()
			}()
			s.drain(ctx, &c)
		})
	}
	return s.measure(ctx)
}

// drain gửi từng tin của kênh c tới khi hết hay tới lần hỏng đầu tiên.
func (s *Service) drain(ctx context.Context, c *Channel) {
	for {
		more, refused, err := s.one(ctx, c)
		if ctx.Err() != nil {
			return
		}
		if refused != nil {
			s.cfg.Log.WarnContext(ctx, "could not send a message", logging.KeyChannel, c.Name, logging.KeyReason, errorKind(refused))
		}
		if err != nil {
			s.store(ctx, err)
		}
		if !more || refused != nil || err != nil {
			return
		}
	}
}

// one nhận một tin của kênh c, hay mọi tin khi chúng đã quá digestFrom, gửi đi, rồi ghi kết quả. more là false khi không còn tin nào. refused là lỗi của kênh, err là lỗi của PostgreSQL; có thể có cả hai. Ba bước là ba giao dịch riêng: không giữ khoá nào của
// PostgreSQL trong lúc chờ một máy chủ ở bên kia thế giới.
func (s *Service) one(ctx context.Context, c *Channel) (more bool, refused, err error) {
	b, err := s.pick(ctx, c)
	if err != nil || len(b.messages) == 0 {
		return false, nil, err
	}
	m := b.messages[0]
	if len(b.messages) > 1 {
		m = digest(b.messages, b.clock)
	}
	sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
	refused = s.deliver(sendCtx, c, m)
	cancel()
	if ctx.Err() != nil && refused != nil {
		return false, nil, ctx.Err() // đang tắt: không phải lỗi của kênh; tin tự tới hạn lại sau holdFor
	}
	// Đang tắt mà thư vừa đi xong thì vẫn phải ghi: không ghi là gửi lại.
	markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookEvery)
	defer cancel()
	if refused != nil {
		s.sent.WithLabelValues(c.Name, "error").Inc()
		return false, refused, s.write(markCtx, func(tx pgx.Tx) error { return failed(markCtx, tx, c, b, refused) })
	}
	s.sent.WithLabelValues(c.Name, "ok").Inc()
	c.Failures = 0
	return true, nil, s.write(markCtx, func(tx pgx.Tx) error { return delivered(markCtx, tx, c, b) })
}

// batch là các tin nhận trong một lượt gửi; rỗng là không có tin nào tới hạn.
type batch struct {
	clock    clock // cách viết giờ của kênh, theo múi giờ đọc ở chính lượt này
	messages []Message
	ids      []uuid.UUID
	attempts int       // của tin bị thử nhiều nhất, tính cả lần này
	heldTo   time.Time // mốc giữ mà claim ghi lên mọi tin trong lượt; failed dùng nó để biết có ai đụng vào tin từ lúc đó
}

// pick nhận các tin sẽ gửi trong lượt này của kênh c, và giữ chúng trong holdFor. Múi giờ của bản cài đi cùng câu nhận,
// nên đổi nó là tin kế đã đúng.
func (s *Service) pick(ctx context.Context, c *Channel) (b batch, err error) {
	rows, err := s.cfg.DB.Query(ctx, claim, c.ID, holdFor, digestFrom, maxDigest)
	if err != nil {
		return batch{}, fmt.Errorf("claim messages: %w", err)
	}
	var (
		id      uuid.UUID
		kind    string
		payload []byte
		at      time.Time
		tried   int
		zone    string
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &kind, &payload, &at, &tried, &b.heldTo, &zone}, func() error {
		if len(b.messages) == 0 {
			b.clock = clockFor(c.Kind, zone) // cùng một giá trị ở mọi dòng; đọc bảng múi giờ một lần
		}
		b.messages = append(b.messages, compose(id, kind, bytes.Clone(payload), at, b.clock))
		b.ids = append(b.ids, id)
		b.attempts = max(b.attempts, tried)
		return nil
	}); err != nil {
		return batch{}, fmt.Errorf("claim messages: %w", err)
	}
	return b, nil
}

// delivered ghi trong tx rằng các tin của b đã tới nơi, và kênh c tốt.
func delivered(ctx context.Context, tx pgx.Tx, c *Channel, b batch) error {
	if _, err := tx.Exec(ctx, markOK, c.ID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, markSent, b.ids)
	return err
}

// failed ghi trong tx rằng kênh c vừa từ chối b vì lỗi refused: tin và kênh cùng lùi, và kênh đỏ thì phần nó còn nợ được giao cho kênh khác.
//
// Người vận hành gọi kênh dậy đúng lúc tin đang bay thì lệnh của họ thắng: lần hỏng này nói về mật khẩu hay mạng của lúc trước đó, nên không đếm và không ghi quãng lùi đè lên. Nhịp kế thử lại, và lần đó mới nói kênh giờ ra sao. Khoá kênh trước khi so mốc, nên
// lệnh kia hoặc đã xong và thấy được ở đây, hoặc đến sau và tự xoá quãng lùi này.
func failed(ctx context.Context, tx pgx.Tx, c *Channel, b batch, refused error) error {
	if _, err := tx.Exec(ctx, lockChannel, c.ID); err != nil {
		return err
	}
	channel, message := waits(refused, c.Failures+1, b.attempts)
	tag, err := tx.Exec(ctx, putBack, b.ids, message, b.heldTo, errorKind(refused))
	if err != nil {
		return err
	}
	if tag.RowsAffected() < int64(len(b.ids)) {
		return nil
	}
	if _, err := tx.Exec(ctx, markBad, c.ID, channel, errorKind(refused), final(refused), redAfter); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, handOver, c.ID, redAfter)
	return err
}

// waits trả hai quãng chờ sau một lần hỏng: của cả kênh, đã hỏng failures lần liền, và của riêng tin vừa thử, đã thử attempts lần. Bên nhận bảo chờ bao lâu thì cả hai chờ đúng chừng ấy: gõ cửa sớm hơn thì Telegram chỉ bắt chờ thêm, muộn hơn thì tin tới muộn vô ích.
//
// Tin có quãng riêng vì kênh được một lần là hết lùi. Một tin mà bên nhận không bao giờ nhận, giữa những tin vẫn đi được, sẽ đứng đầu hàng mãi và cứ 10 giây lại làm kênh hỏng một lần; lùi riêng thì nó ra sau, và các tin khác đi trước.
func waits(err error, failures, attempts int) (channel, message time.Duration) {
	if web, ok := errors.AsType[*statusError](err); ok && web.wait > 0 {
		return web.wait, web.wait
	}
	channel = backoff(failures)
	return channel, max(channel, backoff(attempts))
}

// final báo bên nhận đã nói rõ là không, nên thử thêm cũng vậy.
func final(err error) bool {
	if web, ok := errors.AsType[*statusError](err); ok {
		return web.code/100 == 4 && web.code != http.StatusTooManyRequests && web.code != http.StatusRequestTimeout
	}
	if mail, ok := errors.AsType[*textproto.Error](err); ok {
		return mail.Code/100 == 5
	}
	return errors.Is(err, errSealed) || errors.Is(err, errBadURL) || errors.Is(err, errNoTLS)
}

// write chạy record trong một giao dịch: kết quả của một lần gửi được ghi trọn, hay không ghi gì và tin tự tới hạn lại sau holdFor.
func (s *Service) write(ctx context.Context, record func(pgx.Tx) error) error {
	if err := pgx.BeginFunc(ctx, s.cfg.DB, record); err != nil {
		return fmt.Errorf("record the result of a message: %w", err)
	}
	return nil
}

// deliver mở bí mật của kênh rồi gửi. ctx phải có hạn.
func (s *Service) deliver(ctx context.Context, c *Channel, m Message) error {
	if s.cfg.Key == nil {
		return errSealed
	}
	secret, err := s.cfg.Key.Open(c.sealed, c.bind()...)
	if err != nil {
		return fmt.Errorf("%w: %w", errSealed, err)
	}
	if c.Kind != Email {
		return s.web.send(ctx, c, logging.Secret(secret), m)
	}
	target, err := ParseEmailTarget(c.Target)
	if err != nil {
		return err
	}
	return s.email.send(ctx, target, logging.Secret(secret), m)
}

// backoff là quãng chờ sau lần hỏng thứ n, đếm từ 1.
func backoff(n int) time.Duration {
	return time.Duration(min(float64(firstRetry)*math.Pow(2, float64(max(n, 1)-1)), float64(lastRetry)))
}

// measure đọc số tin đang chờ của mỗi kênh cho /metrics. Kênh đã tắt hay đã xoá thì chuỗi của nó biến mất thay vì đứng yên ở số cuối.
func (s *Service) measure(ctx context.Context) error {
	rows, err := s.cfg.DB.Query(ctx, waiting)
	if err != nil {
		return fmt.Errorf("count waiting messages: %w", err)
	}
	s.waiting.Reset()
	s.oldest.Reset()
	var (
		name   string
		n      int
		oldest float64
	)
	if _, err := pgx.ForEachRow(rows, []any{&name, &n, &oldest}, func() error {
		s.waiting.WithLabelValues(name).Set(float64(n))
		s.oldest.WithLabelValues(name).Set(oldest)
		return nil
	}); err != nil {
		return fmt.Errorf("count waiting messages: %w", err)
	}
	return nil
}
