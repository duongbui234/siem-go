// Package notify gửi tin ra ngoài: sự cố của siem-go và cảnh báo của luật, tới email, Telegram, Slack và webhook (LLD 06 mục 3.7). Mọi câu SQL lên siem.notify_channels và siem.outbox nằm ở đây.
//
// Hai nửa không gọi nhau. Bên có chuyện để nói (monitor, detect) gọi TellIssues hay TellAlerts, qua hàm mà app nối vào, trong đúng giao dịch ghi chuyện đó, nên có chuyện thì có tin và không có chuyện thì không có tin (INV-05). Service lấy
// từng dòng ra gửi, và chỉ đánh dấu đã gửi sau khi bên nhận đã nhận: chết ở giữa thì gửi lại cùng mã, có thể trùng, không bao giờ thiếu.
package notify

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Kind là loại kênh.
type Kind string

// Các loại kênh, cùng chữ với cột kind.
const (
	Email    Kind = "email"
	Telegram Kind = "telegram"
	Slack    Kind = "slack"
	Webhook  Kind = "webhook"
	Teams    Kind = "teams"
)

// Lỗi canh gác của gói.
var (
	// ErrExists: đã có kênh mang tên này.
	ErrExists = errors.New("channel already exists")
	// ErrUnknown: không có kênh mang tên này.
	ErrUnknown = errors.New("unknown channel")
	// ErrBadChannel: tên, đích hay mức của kênh không dùng được.
	ErrBadChannel = errors.New("bad channel")
	// ErrSecretNeeded: đổi đích thì phải nhập lại bí mật. Không thì ai sửa được bảng là lái được một mật khẩu đang có sang máy chủ của họ (ca nano số 18).
	ErrSecretNeeded = errors.New("the target changed, so the secret must be entered again")
)

// Channel là một nơi nhận tin.
type Channel struct {
	ID   uuid.UUID
	Name string
	Kind Kind
	// Target là đích, không bao giờ có bí mật. Email: smtp://người-dùng@máy:cổng/người-nhận (ParseEmailTarget). Telegram: mã cuộc trò chuyện. Slack: tên máy hooks.slack.com. Webhook: https://máy, không có đường dẫn (WebhookSecret). Teams: tên máy của địa chỉ Workflows (TeamsSecret).
	Target string
	// MinSeverity là mức cảnh báo thấp nhất kênh nhận, 1 tới 5. UrgentOnly là chỉ nhận sự cố gấp.
	MinSeverity int
	UrgentOnly  bool
	Enabled     bool

	Failures  int // liên tiếp
	LastOK    *time.Time
	LastError *string
	sealed    []byte
}

// Red báo kênh đã hỏng đủ nhiều lần liền để các kênh khác nhận thay.
func (c Channel) Red() bool { return c.Failures >= redAfter }

// bind là chỗ của bí mật: nó chỉ mở được khi kênh vẫn là kênh đó và đích vẫn là đích đó.
func (c Channel) bind() []string { return []string{"channel", c.ID.String(), c.Target} }

// CheckTarget kiểm đích của một kênh loại kind. Lỗi bọc ErrBadChannel.
func CheckTarget(kind Kind, target string) error {
	k, ok := kinds[kind]
	if !ok {
		return fmt.Errorf("%w: kind %q: want email, telegram, slack, webhook or teams", ErrBadChannel, kind)
	}
	if err := k.checkTarget(target); err != nil {
		return fmt.Errorf("%w: %w", ErrBadChannel, err)
	}
	return nil
}

// checkBoth kiểm đích, và bí mật khi có đưa.
func (c Channel) checkBoth(secret *logging.Secret) error {
	if err := CheckTarget(c.Kind, c.Target); err != nil || secret == nil {
		return err
	}
	if *secret == "" {
		return fmt.Errorf("%w: %s needs a secret", ErrBadChannel, c.Kind)
	}
	if err := kinds[c.Kind].checkSecret(c.Target, *secret); err != nil {
		return fmt.Errorf("%w: %w", ErrBadChannel, err)
	}
	return nil
}

// DB là phần của *pgxpool.Pool và *pgx.Conn mà gói này dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const (
	insertChannel = `INSERT INTO siem.notify_channels (id, name, kind, target, secret_sealed, min_severity, urgent_only, enabled)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`
	// channelColumns không có secret_sealed: siem_api không đọc được cột đó (migration 00035), và chỉ bên gửi cần nó.
	channelColumns = `id, name, kind, target, min_severity, urgent_only, enabled, failures, last_ok_at, last_error`
	selectChannels = `SELECT ` + channelColumns + ` FROM siem.notify_channels `
	selectSealed   = `SELECT ` + channelColumns + `, secret_sealed FROM siem.notify_channels `
	updateChannel  = `UPDATE siem.notify_channels SET target = $2, min_severity = $3, urgent_only = $4, enabled = $5,
    failures = 0, retry_at = NULL WHERE id = $1`
	updateSecret = `UPDATE siem.notify_channels SET secret_sealed = $2 WHERE id = $1`
	// passOn chép các tin kênh $1 còn nợ sang mọi kênh khác đang bật; khoá duy nhất của outbox bỏ bản đã có.
	//nolint:gosec // G101: câu SQL, không phải mật khẩu
	passOn = `INSERT INTO siem.outbox (channel_id, kind, ref_id, payload)
SELECT c.id, o.kind, o.ref_id, o.payload FROM siem.outbox AS o CROSS JOIN siem.notify_channels AS c
WHERE o.channel_id = $1 AND o.kind <> 'test' AND o.sent_at IS NULL AND o.dropped_at IS NULL AND c.enabled AND c.id <> $1
ON CONFLICT DO NOTHING`
	othersEnabled = `SELECT EXISTS (SELECT FROM siem.notify_channels WHERE enabled AND id <> $1)`
	countDebt     = `SELECT count(*) FROM siem.outbox WHERE channel_id = $1 AND sent_at IS NULL AND dropped_at IS NULL`
)

// Add khai một kênh mới. secret được khoá bằng key trước khi rời hàm này. Cần tài khoản quản trị. Lỗi: ErrExists, ErrBadChannel.
func Add(ctx context.Context, db DB, key secretbox.Key, c Channel, secret logging.Secret) error {
	if err := c.checkBoth(&secret); err != nil {
		return err
	}
	c.ID = uuid.New()
	_, err := db.Exec(ctx, insertChannel, c.ID, c.Name, c.Kind, c.Target, key.Seal([]byte(secret.Reveal()), c.bind()...), c.MinSeverity, c.UrgentOnly, c.Enabled)
	if err != nil {
		return fmt.Errorf("add channel %q: %w", c.Name, constraint(err))
	}
	return nil
}

// Change là phần cần sửa của một kênh; trường nil là giữ nguyên.
type Change struct {
	Target      *string
	Secret      *logging.Secret
	MinSeverity *int
	UrgentOnly  *bool
	Enabled     *bool
}

// Debt là số phận của các tin mà một kênh còn nợ lúc nó bị tắt; hai số không khi kênh đang bật.
type Debt struct {
	Moved int64 // đã giao cho các kênh khác, và bỏ ở kênh này
	Kept  int64 // còn nằm lại, vì không kênh nào khác đang bật
}

// Update sửa kênh name, và cho nó thử lại ngay: người vừa sửa mật khẩu không phải đợi hết quãng lùi. Tắt kênh thì tin nó còn nợ được giao cho mọi kênh khác, vì từ đó không ai gửi chúng nữa. Đổi Target mà không đưa Secret là ErrSecretNeeded.
// Không đưa Secret thì bí mật đang cất không bị đọc hay ghi lại. Chạy được bằng tài khoản quản trị hay siem_api.
func Update(ctx context.Context, db DB, key secretbox.Key, name string, ch Change) (debt Debt, err error) {
	c, err := Find(ctx, db, name)
	if err != nil {
		return debt, err
	}
	moved := ch.Target != nil && *ch.Target != c.Target
	if moved && ch.Secret == nil {
		return debt, fmt.Errorf("update channel %q: %w", name, ErrSecretNeeded)
	}
	if ch.Target != nil {
		c.Target = *ch.Target
	}
	if ch.MinSeverity != nil {
		c.MinSeverity = *ch.MinSeverity
	}
	if ch.UrgentOnly != nil {
		c.UrgentOnly = *ch.UrgentOnly
	}
	if ch.Enabled != nil {
		c.Enabled = *ch.Enabled
	}
	if err := c.checkBoth(ch.Secret); err != nil {
		return debt, err
	}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, updateChannel, c.ID, c.Target, c.MinSeverity, c.UrgentOnly, c.Enabled); err != nil {
			return err
		}
		if ch.Secret != nil {
			if _, err := tx.Exec(ctx, updateSecret, c.ID, key.Seal([]byte(ch.Secret.Reveal()), c.bind()...)); err != nil {
				return err
			}
		}
		if c.Enabled {
			_, err := tx.Exec(ctx, retryWaiting, c.ID)
			return err
		}
		debt, err = settleDebt(ctx, tx, c.ID)
		return err
	}); err != nil {
		return Debt{}, fmt.Errorf("update channel %q: %w", name, constraint(err))
	}
	return debt, nil
}

// settleDebt giao tin mà kênh id, vừa bị tắt, còn nợ cho các kênh đang bật. Không còn kênh nào thì để nguyên: bỏ đi là mất tin mà không ai biết.
func settleDebt(ctx context.Context, tx pgx.Tx, id uuid.UUID) (d Debt, err error) {
	var others bool
	if err := tx.QueryRow(ctx, othersEnabled, id).Scan(&others); err != nil {
		return d, err
	}
	if !others {
		return d, tx.QueryRow(ctx, countDebt, id).Scan(&d.Kept)
	}
	if _, err := tx.Exec(ctx, passOn, id); err != nil {
		return d, err
	}
	tag, err := tx.Exec(ctx, dropWaiting, id)
	return Debt{Moved: tag.RowsAffected()}, err
}

// Find trả kênh mang tên name, hay ErrUnknown. Không kèm bí mật.
func Find(ctx context.Context, db DB, name string) (Channel, error) {
	found, err := channels(ctx, db, false, "WHERE name = $1", name)
	if err != nil {
		return Channel{}, err
	}
	if len(found) == 0 {
		return Channel{}, fmt.Errorf("%w %q", ErrUnknown, name)
	}
	return found[0], nil
}

// Channels trả mọi kênh, xếp theo tên. Không kèm bí mật.
func Channels(ctx context.Context, db DB) ([]Channel, error) {
	return channels(ctx, db, false, "ORDER BY name")
}

// channels đọc các kênh theo phần đuôi where của câu hỏi; sealed thì kèm bí mật đã khoá, chỉ bên gửi dùng.
func channels(ctx context.Context, db DB, sealed bool, where string, args ...any) ([]Channel, error) {
	query := selectChannels
	if sealed {
		query = selectSealed
	}
	rows, err := db.Query(ctx, query+where, args...)
	if err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c Channel, err error) {
		dest := []any{&c.ID, &c.Name, &c.Kind, &c.Target, &c.MinSeverity, &c.UrgentOnly, &c.Enabled, &c.Failures, &c.LastOK, &c.LastError}
		if sealed {
			dest = append(dest, &c.sealed)
		}
		return c, row.Scan(dest...)
	})
	if err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	return out, nil
}

// constraint đổi lỗi ràng buộc của PostgreSQL thành lỗi canh gác của gói; lỗi khác trả nguyên.
func constraint(err error) error {
	pgErr, ok := errors.AsType[*pgconn.PgError](err)
	if !ok {
		return err
	}
	switch pgErr.ConstraintName {
	case "notify_channels_name_key":
		return ErrExists
	case "notify_channels_name_check":
		return fmt.Errorf("%w: want a name of 1 to 32 characters of a-z, 0-9 and -, starting with a letter", ErrBadChannel)
	case "notify_channels_min_severity_check":
		return fmt.Errorf("%w: want a severity from 1 to 5", ErrBadChannel)
	}
	return err
}

const (
	retryWaiting = `UPDATE siem.outbox SET next_attempt_at = now() WHERE channel_id = $1 AND sent_at IS NULL AND dropped_at IS NULL`
	wakeChannel  = `UPDATE siem.notify_channels SET retry_at = NULL WHERE id = $1`
	dropWaiting  = `UPDATE siem.outbox SET dropped_at = now() WHERE channel_id = $1 AND sent_at IS NULL AND dropped_at IS NULL` //nolint:gosec // G101: câu SQL, không phải mật khẩu
	countWaiting = `SELECT channel_id, count(*), min(created_at) FROM siem.outbox WHERE sent_at IS NULL AND dropped_at IS NULL GROUP BY channel_id`

	insertTest = `INSERT INTO siem.outbox (id, channel_id, kind, ref_id, payload) VALUES ($1::uuid, $2, 'test', $1::uuid::text, '{}')`
	readTest   = `SELECT o.sent_at IS NOT NULL, o.attempts, c.failures, coalesce(c.last_error, '') FROM siem.outbox AS o JOIN siem.notify_channels AS c ON c.id = o.channel_id WHERE o.id = $1`
	dropTest   = `UPDATE siem.outbox SET dropped_at = now() WHERE id = $1 AND sent_at IS NULL`
)

// Retry cho kênh name gửi lại ngay mọi tin đang chờ, và trả số tin đó. Một lần gửi đang bay mà hỏng sau lệnh này thì không ghi đè lên nó (failed ở service.go).
func Retry(ctx context.Context, db DB, name string) (n int64, err error) {
	c, err := Find(ctx, db, name)
	if err != nil {
		return 0, err
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, wakeChannel, c.ID); err != nil { // kênh trước, tin sau
			return err
		}
		tag, err := tx.Exec(ctx, retryWaiting, c.ID)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("retry channel %q: %w", name, err)
	}
	return n, nil
}

// Drop bỏ mọi tin đang chờ của kênh name, và trả số tin đó. Dòng còn trong bảng, có giờ bị bỏ. Cần tài khoản quản trị: tiến trình không tự bỏ tin nào.
func Drop(ctx context.Context, db DB, name string) (int64, error) {
	c, err := Find(ctx, db, name)
	if err != nil {
		return 0, err
	}
	tag, err := db.Exec(ctx, dropWaiting, c.ID)
	if err != nil {
		return 0, fmt.Errorf("drop messages of channel %q: %w", name, err)
	}
	return tag.RowsAffected(), nil
}

// Backlog là những gì một kênh còn nợ.
type Backlog struct {
	Waiting int
	Oldest  time.Time
}

// Backlogs trả phần còn nợ của mọi kênh có tin đang chờ.
func Backlogs(ctx context.Context, db DB) (map[uuid.UUID]Backlog, error) {
	rows, err := db.Query(ctx, countWaiting)
	if err != nil {
		return nil, fmt.Errorf("count waiting messages: %w", err)
	}
	var (
		id  uuid.UUID
		b   Backlog
		out = map[uuid.UUID]Backlog{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &b.Waiting, &b.Oldest}, func() error {
		out[id] = b
		return nil
	}); err != nil {
		return nil, fmt.Errorf("count waiting messages: %w", err)
	}
	return out, nil
}

// alertSent hỏi tin về cảnh báo $2 ở kênh $1.
const alertSent = `SELECT sent_at IS NOT NULL FROM siem.outbox WHERE channel_id = $1 AND kind = '` + kindAlert + `' AND ref_id = $2`

// AlertSent báo cảnh báo alert có tin cho kênh channel không, và tin đó đã gửi xong chưa.
func AlertSent(ctx context.Context, db DB, channel uuid.UUID, alert string) (queued, sent bool, err error) {
	err = db.QueryRow(ctx, alertSent, channel, alert).Scan(&sent)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("read the message about alert %s: %w", alert, err)
	}
	return true, sent, nil
}

const (
	// testEvery là nhịp hỏi của Test.
	testEvery = 500 * time.Millisecond
	// dropWithin là hạn bỏ một tin thử. Riêng khỏi ctx của người gọi: hết hạn hay Ctrl-C chính là lúc phải bỏ nó.
	dropWithin = 5 * time.Second
)

// Vì sao một tin thử không tới nơi. Mọi lỗi này bọc ErrNotSent.
var (
	// ErrNotSent là lỗi khi tin thử không tới nơi; câu lỗi mang loại lỗi của kênh.
	ErrNotSent = errors.New("the test message was not sent")
	// ErrChannelOff: kênh đang tắt nên không thử được.
	ErrChannelOff = fmt.Errorf("%w: the channel is disabled", ErrNotSent)
	// ErrNotPickedUp: hết hạn chờ mà jobs chưa đụng tới tin.
	ErrNotPickedUp = fmt.Errorf("%w: the jobs target did not pick it up; is it running with SIEM_INSTALL_KEY?", ErrNotSent)
	// ErrNoAnswer: jobs đã gửi nhưng bên nhận chưa trả lời trong hạn.
	ErrNoAnswer = fmt.Errorf("%w: the other side has not answered yet", ErrNotSent)
)

// SendError là bên gửi đã thử và hỏng. Kind là loại lỗi như cột last_error: "timeout", "http-403", "blocked"…
type SendError struct{ Kind string }

// Error cài error.
func (e *SendError) Error() string { return ErrNotSent.Error() + ": " + e.Kind }

// Unwrap để errors.Is(err, ErrNotSent) đúng.
func (e *SendError) Unwrap() error { return ErrNotSent }

// TestMessage là một tin thử đã nằm trong hộp chờ, chưa biết có tới nơi không.
type TestMessage struct {
	ID       uuid.UUID
	channel  string
	failures int // số lần kênh đã hỏng liền trước khi có tin này
}

// QueueTest đưa một tin thử cho kênh name vào hộp chờ. Tách khỏi phần chờ (Await) để người gọi đưa nó vào trong
// một giao dịch của mình (siemctl ghi kiểm toán cùng giao dịch đó): jobs chỉ thấy tin sau COMMIT. Cần tài
// khoản quản trị. Lỗi: ErrNotFound, và ErrNotSent khi kênh đang tắt.
func QueueTest(ctx context.Context, db DB, name string) (TestMessage, error) {
	c, err := Find(ctx, db, name)
	if err != nil {
		return TestMessage{}, err
	}
	if !c.Enabled {
		return TestMessage{}, fmt.Errorf("%w: %q", ErrChannelOff, name)
	}
	m := TestMessage{ID: uuid.New(), channel: name, failures: c.Failures}
	if err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, wakeChannel, c.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, insertTest, m.ID, c.ID)
		return err
	}); err != nil {
		return TestMessage{}, fmt.Errorf("queue a test message for channel %q: %w", name, err)
	}
	return m, nil
}

// Await chờ target jobs gửi tin thử, tối đa within. Không gửi được thì tin thử bị bỏ, để nó không tới nơi vào ba
// giờ sau.
func (m TestMessage) Await(ctx context.Context, db DB, within time.Duration) error {
	if err := awaitTest(ctx, db, m.ID, m.failures, within); err != nil {
		return errors.Join(err, dropOne(ctx, db, m.ID))
	}
	return nil
}

// Test đưa một tin thử vào hộp chờ và chờ target jobs gửi nó, tối đa within (QueueTest rồi Await). Đi qua jobs
// chứ không gửi từ đây: thứ cần biết là khoá, mạng và mật khẩu ở chỗ jobs chạy có đúng không. Trả mã gửi.
func Test(ctx context.Context, db DB, name string, within time.Duration) (uuid.UUID, error) {
	m, err := QueueTest(ctx, db, name)
	if err != nil {
		return uuid.Nil, err
	}
	return m.ID, m.Await(ctx, db, within)
}

// awaitTest chờ tin thử id tới nơi, tối đa within; before là số lần kênh đã hỏng liền trước khi có nó. Câu hỏi không bị huỷ theo ctx: huỷ giữa một câu thì pgx đóng luôn kết nối, và siemctl chỉ có một kết nối để bỏ tin thử.
func awaitTest(ctx context.Context, db DB, id uuid.UUID, before int, within time.Duration) error {
	limit := time.NewTimer(within)
	defer limit.Stop()
	t := time.NewTicker(testEvery)
	defer t.Stop()
	for {
		var (
			sent     bool
			attempts int
			failures int
			failure  string
		)
		asking, cancel := context.WithTimeout(context.WithoutCancel(ctx), dropWithin)
		err := db.QueryRow(asking, readTest, id).Scan(&sent, &attempts, &failures, &failure)
		cancel()
		switch {
		case err != nil:
			return fmt.Errorf("read the test message: %w", err)
		case sent:
			return nil
		case attempts > 0 && failures > before: // lỗi của lần này, không phải lỗi cũ còn ghi ở kênh
			return &SendError{Kind: failure}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %w", ErrNotSent, ctx.Err())
		case <-limit.C:
			if attempts > 0 {
				return ErrNoAnswer
			}
			return ErrNotPickedUp
		case <-t.C:
		}
	}
}

// dropOne bỏ một tin thử chưa gửi được, kể cả khi ctx đã huỷ: để lại thì nó tới nơi ba giờ sau, lúc không ai còn nhớ đã thử.
func dropOne(ctx context.Context, db DB, id uuid.UUID) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dropWithin)
	defer cancel()
	if _, err := db.Exec(ctx, dropTest, id); err != nil {
		return fmt.Errorf("drop the test message: %w", err)
	}
	return nil
}
