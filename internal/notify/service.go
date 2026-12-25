package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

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
)

// errSealed là lỗi khi không mở được bí mật của kênh: sai khoá bản cài, hay dòng trong bảng đã bị sửa.
var errSealed = errors.New("channel secret cannot be opened")

const (
	// dueChannels trả các kênh có tin tới hạn. Kênh đang lùi thì không: thử lại theo từng tin thì hai mươi tin đang chờ là hai mươi lần gõ sai mật khẩu mỗi lượt, và nhà cung cấp thư khoá hộp thư.
	dueChannels = `WHERE enabled AND coalesce(retry_at <= now(), true) AND EXISTS (
    SELECT FROM siem.outbox AS o WHERE o.channel_id = notify_channels.id AND o.sent_at IS NULL AND o.dropped_at IS NULL AND o.next_attempt_at <= now()) ORDER BY name`

	// claim nhận một tin và đẩy lần thử kế đi trước khi gửi. SKIP LOCKED để hai bản jobs không chờ nhau và không cùng nhận một tin.
	claim = `WITH due AS (
    SELECT id FROM siem.outbox WHERE channel_id = $1 AND sent_at IS NULL AND dropped_at IS NULL AND next_attempt_at <= now()
    ORDER BY next_attempt_at, created_at LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE siem.outbox AS o SET attempts = o.attempts + 1, next_attempt_at = now() + $2::interval FROM due WHERE o.id = due.id
RETURNING o.id, o.kind, o.payload, o.created_at, o.attempts`

	markSent = `UPDATE siem.outbox SET sent_at = now() WHERE id = $1`
	markOK   = `UPDATE siem.notify_channels SET failures = 0, retry_at = NULL, last_ok_at = now(), last_error = NULL WHERE id = $1`

	putBack = `UPDATE siem.outbox SET next_attempt_at = now() + $2::interval WHERE id = $1`
	markBad = `UPDATE siem.notify_channels SET failures = failures + 1, retry_at = now() + $2::interval, last_error = $3 WHERE id = $1`

	waiting = `SELECT c.name, count(o.id), coalesce(extract(epoch FROM now() - min(o.created_at)), 0)::float8
FROM siem.notify_channels AS c LEFT JOIN siem.outbox AS o ON o.channel_id = c.id AND o.sent_at IS NULL AND o.dropped_at IS NULL
WHERE c.enabled GROUP BY c.name`
)

// Config là những gì một Service cần.
type Config struct {
	DB   DB             // đăng nhập bằng siem_app
	Key  *secretbox.Key // khoá của bản cài; nil là chưa có, và khi đó không kênh nào gửi được
	Dial dialer         // egress.Client: mọi kết nối ra ngoài đi qua phép chặn địa chỉ nội bộ
	Log  *slog.Logger
	// Roots thay CA của hệ điều hành; chỉ test đặt.
	Roots *x509.CertPool
}

// Service gửi các tin đang chờ. Nhiều bản jobs cùng chạy được.
type Service struct {
	cfg     Config
	email   emailer
	sent    *prometheus.CounterVec
	waiting *prometheus.GaugeVec
	oldest  *prometheus.GaugeVec

	mu   sync.Mutex
	busy map[uuid.UUID]bool // kênh đang có goroutine gửi
	wg   sync.WaitGroup
}

// New đăng ký số đo và trả Service; chưa gửi gì.
func New(cfg Config, reg prometheus.Registerer) (*Service, error) {
	s := &Service{
		cfg: cfg, email: emailer{cfg.Dial, cfg.Roots}, busy: map[uuid.UUID]bool{},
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

// Run gửi tin tới khi ctx huỷ, rồi chờ các lần gửi đang dở thôi hẳn. Mỗi kênh có tin là một goroutine riêng, nên một máy chủ thư đang treo không giữ tin của kênh khác. PostgreSQL chết thì log một lần và thử lại ở nhịp sau: tin còn nguyên trong bảng.
func (s *Service) Run(ctx context.Context) error {
	defer s.wg.Wait()
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	down := false
	for {
		err := s.look(ctx)
		switch {
		case ctx.Err() != nil:
			return nil
		case err != nil && !down:
			s.cfg.Log.WarnContext(ctx, "could not look for messages to send", logging.KeyError, err)
		case err == nil && down:
			s.cfg.Log.InfoContext(ctx, "looking for messages to send again")
		}
		down = err != nil
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// look bật một goroutine cho mỗi kênh có tin tới hạn mà chưa có ai gửi, rồi đọc lại số đo.
func (s *Service) look(ctx context.Context) error {
	due, err := channels(ctx, s.cfg.DB, dueChannels)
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
	for ctx.Err() == nil {
		more, err := s.one(ctx, c)
		if err != nil {
			if ctx.Err() == nil {
				s.cfg.Log.WarnContext(ctx, "could not send a message", logging.KeyChannel, c.Name, logging.KeyReason, errorKind(err))
			}
			return
		}
		if !more {
			return
		}
	}
}

// one nhận một tin của kênh c, gửi nó, rồi ghi kết quả. more là false khi không còn tin nào. Ba bước là ba giao dịch riêng: không giữ khoá nào của PostgreSQL trong lúc chờ một máy chủ ở bên kia thế giới.
func (s *Service) one(ctx context.Context, c *Channel) (more bool, err error) {
	var (
		m        Message
		kind     string
		payload  []byte
		attempts int
	)
	err = s.cfg.DB.QueryRow(ctx, claim, c.ID, holdFor).Scan(&m.ID, &kind, &payload, &m.At, &attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim a message: %w", err)
	}
	sendCtx, cancel := context.WithTimeout(ctx, sendTimeout)
	err = s.deliver(sendCtx, c, compose(m.ID, kind, payload, m.At))
	cancel()
	if ctx.Err() != nil && err != nil {
		return false, ctx.Err() // đang tắt: không phải lỗi của kênh; tin tự tới hạn lại sau holdFor
	}
	// Đang tắt mà thư vừa đi xong thì vẫn phải ghi: không ghi là gửi lại.
	markCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lookEvery)
	defer cancel()
	if err != nil {
		s.sent.WithLabelValues(c.Name, "error").Inc()
		return false, errors.Join(err, s.write(markCtx, []step{
			{putBack, []any{m.ID, backoff(attempts)}},
			{markBad, []any{c.ID, backoff(c.Failures + 1), errorKind(err)}},
		}))
	}
	s.sent.WithLabelValues(c.Name, "ok").Inc()
	c.Failures = 0
	return true, s.write(markCtx, []step{{markSent, []any{m.ID}}, {markOK, []any{c.ID}}})
}

// step là một câu ghi cùng tham số của nó.
type step struct {
	sql  string
	args []any
}

// write chạy các câu ghi trong một giao dịch.
func (s *Service) write(ctx context.Context, steps []step) error {
	return pgx.BeginFunc(ctx, s.cfg.DB, func(tx pgx.Tx) error {
		for _, st := range steps {
			if _, err := tx.Exec(ctx, st.sql, st.args...); err != nil {
				return fmt.Errorf("record the result of a message: %w", err)
			}
		}
		return nil
	})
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
