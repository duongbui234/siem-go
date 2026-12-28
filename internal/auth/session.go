package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Đăng nhập và phiên (LLD 07 mục 3.4). Phiên nằm trong PostgreSQL chứ không trong một token tự ký: khoá người hay đổi
// vai trò có hiệu lực ngay ở yêu cầu kế tiếp (INV-09), và không thêm máy api nào phải biết gì của máy kia.

// Hạn và trần của phiên.
const (
	SessionIdle = 60 * time.Minute // không dùng quá chừng này thì hết
	SessionLife = 12 * time.Hour   // dùng liên tục cũng hết sau chừng này
	MaxSessions = 20               // phiên cùng lúc của một người; phiên mới đẩy phiên cũ nhất ra

	sessionTouch = time.Minute // last_seen_at chỉ ghi lại khi đã cũ hơn, để không phải ghi ở mỗi yêu cầu
	// freshFor là quãng sau khi đăng nhập mà phiên còn được coi là "vừa đăng nhập": người không có mật khẩu chỉ đăng ký
	// được mã hai lớp trong quãng đó, vì không có mật khẩu nào để hỏi lại.
	freshFor     = 10 * time.Minute
	tokenBytes   = 32
	maxUserAgent = 256 // byte

	// hashSlots là số phép băm mật khẩu cùng lúc. Đo ngày 27/12/2026: 1, 2, 4 phép chạm 58, 113, 214 MiB.
	hashSlots = 2
	hashWait  = 2 * time.Second // chờ tới lượt lâu hơn thì ErrBusy
)

var (
	// ErrDenied là đăng nhập không được. Cùng một lỗi cho sai mật khẩu, tên không có, người bị khoá và người đang phải
	// chờ: phân biệt là cho người lạ biết tên nào có thật.
	ErrDenied = errors.New("login refused")
	// ErrBusy là đang có quá nhiều mật khẩu phải kiểm. Thử lại sau là được.
	ErrBusy = errors.New("too many logins are being checked")
	// ErrClockSkew là mã hai lớp của một bước đã qua: giờ của điện thoại và máy chủ lệch nhau. Nó bọc ErrDenied, nên
	// vẫn được tính là một lần đoán sai.
	ErrClockSkew = fmt.Errorf("%w: the code is from an earlier time", ErrDenied)
)

// ThrottledError là địa chỉ gửi đã đăng nhập hỏng quá nhiều lần; thử lại sau Wait. Lần này chưa được kiểm gì cả, nên
// nó không nói gì về tên hay mật khẩu.
type ThrottledError struct{ Wait time.Duration }

// Error cài error.
func (e *ThrottledError) Error() string {
	return fmt.Sprintf("too many failed logins from this address, retry in %s", e.Wait)
}

// Denials nhận những lần đăng nhập bị từ chối để ghi kiểm toán có trần; *audit.Folder cài nó.
type Denials interface {
	Denied(ctx context.Context, typed string, e audit.Entry)
}

var _ Denials = (*audit.Folder)(nil)

// Origin là nơi một yêu cầu đến từ, cho kiểm toán và bảng phiên.
type Origin struct {
	ClientIP  netip.Addr // zero khi không đọc được
	RequestID string
	UserAgent string
}

// Session là một phiên vừa tạo. Token chỉ có ở đây và ở cookie của trình duyệt; bảng giữ SHA-256 của nó.
type Session struct {
	Token   logging.Secret
	Expires time.Time
}

// Authenticator đăng nhập người dùng và trả lời "token này là ai". Nó chạy bằng role siem_api. Dùng đồng thời được:
// mọi yêu cầu của api dùng chung một cái, và số đếm theo địa chỉ nằm trong nó.
type Authenticator struct {
	db        DB
	denials   Denials
	addresses *AddressLimiter
	slots     chan struct{} // mỗi phần tử là một phép băm đang chạy
	wait      time.Duration
	// dummy là băm của một chuỗi không ai biết. Tên không có thật vẫn được so với nó, nên giờ trả lời không lộ tên
	// nào có thật.
	dummy       PasswordHash
	key         secretbox.Key    // khoá bản cài: niêm khoá TOTP trước khi cất
	alarm       Alarm            // báo khi tài khoản khẩn cấp vào; nil ở bản không cho ai đăng nhập
	now         func() time.Time // giờ của mã TOTP và quy tắc khoá vắng; bài thử thay. Hạn phiên, bước chờ theo giờ PostgreSQL
	afterVerify func()           // chỉ bài thử đặt
	sso         *singleSignOn    // nil: không đăng nhập qua nhà cung cấp OIDC (oidc.go)
	report      RefreshReport    // nil được: nhận kết quả mỗi lần hỏi lại nhà cung cấp (refresh.go)
}

// NewAuthenticator trả Authenticator trên db, ghi lần bị từ chối vào denials (bắt buộc). key là khoá bản cài: khoá
// TOTP của mỗi người được niêm bằng nó, nên mọi bản api dùng chung một khoá mới đọc được của nhau. alarm báo mỗi lần
// tài khoản khẩn cấp vào; bản chỉ đọc khoá và phiên (REST) để nil, còn bản cho người đăng nhập thì phải có. Tốn một
// phép băm (khoảng 20 ms) để dựng băm giả.
func NewAuthenticator(db DB, denials Denials, key secretbox.Key, alarm Alarm, opts ...Option) *Authenticator {
	secret := make([]byte, tokenBytes)
	_, _ = rand.Read(secret) // không bao giờ lỗi
	a := &Authenticator{
		db: db, denials: denials, addresses: NewAddressLimiter(),
		slots: make(chan struct{}, hashSlots), wait: hashWait, dummy: newHash(secret), key: key, alarm: alarm, now: time.Now,
	}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

// reserveAttempt đếm lần thử TRƯỚC khi băm và đặt giờ phải chờ từ lần thứ 5 trở đi (1, 2, 4… tối đa 60 giây). Đếm
// trong một câu UPDATE nên PostgreSQL khoá dòng: 100 lần cùng lúc thì đúng 5 lần lọt. Băm rồi mới đếm thì cả 100 đều
// thấy "chưa sai lần nào". user_id NULL nghĩa là không có tài khoản nào đang thử được mang tên đó; mật khẩu đầu đã quá
// hạn cũng vậy, nên nó ra cùng một câu từ chối như sai mật khẩu.
//
// $2 là "chỉ tài khoản khẩn cấp": bản cài đăng nhập qua nhà cung cấp không nhận mật khẩu của người khác nữa (LLD 10
// mục 3.6). Họ đi đúng đường của một tên đang phải chờ, nên câu trả lời và giờ trả lời không lộ lý do, và không ai
// làm họ phải chờ ở bước mã được bằng cách đoán mật khẩu.
//
// Cột cuối viết một bản ghi WAL rỗng, để COMMIT phải ghi xuống đĩa cả khi UPDATE không đụng dòng nào. Không có nó thì
// tên lạ không tốn lần fsync mà tên thật tốn (đo ngày 28/12/2026: 0,3 ms so với 1 ms). Chỉ xin mã giao dịch
// (pg_current_xact_id) không đủ: PostgreSQL không chờ đĩa cho một giao dịch chưa viết WAL nào.
const reserveAttempt = `WITH attempt AS (
    UPDATE siem.users SET
        failed_logins = failed_logins + 1,
        retry_at = CASE WHEN failed_logins + 1 >= 5
            THEN now() + least(interval '1 second' * 2 ^ least(failed_logins + 1 - 5, 6), interval '60 seconds') END
    WHERE login = $1 AND disabled_at IS NULL AND (retry_at IS NULL OR retry_at <= now())
        AND (password_expires_at IS NULL OR password_expires_at > now()) AND (NOT $2::boolean OR emergency)
    RETURNING user_id, password_hash, totp_secret IS NOT NULL AS has_totp)
SELECT EXISTS (SELECT 1 FROM siem.users WHERE login = $1), attempt.user_id, attempt.password_hash,
    coalesce(attempt.has_totp, false), pg_logical_emit_message(true, 'siem.login', '')::text
FROM (SELECT 1) AS one LEFT JOIN attempt ON true`

// Login kiểm mật khẩu của login. Người không có mã hai lớp được một phiên ngay; phiên cùng dòng kiểm toán "auth.login"
// được ghi trong một giao dịch, nên không có phiên nào không để lại dấu. Người có mã chỉ được một bước chờ
// (SignIn.Pending), để gửi mã cho CompleteLogin; next là đường sẽ quay lại sau đó, giữ cùng bước chờ.
//
// Lỗi: ErrDenied, ErrBusy, *ThrottledError, pgdb.ErrCommitUnknown (không biết phiên đã được tạo chưa; người gọi đăng
// nhập lại), hay lỗi của PostgreSQL. Chặn tới khi xong hay ctx huỷ.
func (a *Authenticator) Login(ctx context.Context, login string, password logging.Secret, next string, from Origin) (SignIn, error) {
	login = NormaliseLogin(login)
	var in SignIn
	err := a.withPassword(ctx, "auth.login", login, password, from, func(account reserved) (err error) {
		if account.totp {
			in.Pending, err = a.pend(ctx, account, next)
			return err
		}
		in.Session, err = a.create(ctx, login, account.id, account.hash, from)
		return err
	})
	if err != nil {
		return SignIn{}, err
	}
	return in, nil
}

// withPassword là chỗ duy nhất một mật khẩu gõ vào được so với tài khoản: đăng nhập và đổi mật khẩu đi cùng đường,
// cùng số đếm theo địa chỉ và theo tài khoản, cùng trần băm, nên không có lối nào đoán mật khẩu nhanh hơn lối kia.
// Đúng thì gọi then, trong lúc vẫn giữ chỗ băm. Lần bị từ chối (kể cả ErrDenied do then trả) đi vào Denials dưới tên
// action, có trần, và tính cho địa chỉ.
func (a *Authenticator) withPassword(ctx context.Context, action, login string, password logging.Secret, from Origin,
	then func(reserved) error,
) (err error) {
	// Địa chỉ đang phải chờ thì dừng ở đây: không chiếm chỗ băm, không đụng tài khoản nào.
	giveBack, wait := a.addresses.Take(from.ClientIP)
	if wait > 0 {
		return &ThrottledError{Wait: wait}
	}
	var account reserved
	defer func() {
		if errors.Is(err, ErrDenied) {
			a.denied(ctx, action, login, account.exists, from)
			return
		}
		giveBack() // đúng mật khẩu, hay không kiểm được: không tính cho địa chỉ
	}()

	// Xin chỗ băm trước khi đếm cho tài khoản: hàng đợi đầy thì người gọi không mất một lần thử.
	timer := time.NewTimer(a.wait)
	defer timer.Stop()
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	case <-timer.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}

	account, err = a.reserve(ctx, login, a.sso != nil)
	if err != nil {
		return err
	}
	stored := account.hash
	if stored == "" {
		stored = a.dummy
	}
	ok, err := VerifyPassword(stored, password)
	if err != nil {
		return fmt.Errorf("check password of %q: %w", login, err) // chỉ khi dòng trong bảng bị sửa hỏng
	}
	if account.hash == "" || !ok {
		return ErrDenied
	}
	if a.afterVerify != nil {
		a.afterVerify()
	}
	return then(account)
}

// reserved là kết quả của một lần giữ chỗ.
type reserved struct {
	exists bool         // có người mang tên này, dù đang được thử hay không
	id     string       // rỗng: không có tài khoản nào đang thử được
	hash   PasswordHash // rỗng cùng với id, và ở người không có mật khẩu (chỉ vào qua nhà cung cấp)
	totp   bool         // đã đăng ký mã hai lớp
}

// reserve chạy reserveAttempt; emergencyOnly thì chỉ giữ chỗ cho tài khoản khẩn cấp. Tên không hợp lệ không tới
// PostgreSQL: không ai mang nó được, và luật đặt tên không bí mật.
func (a *Authenticator) reserve(ctx context.Context, login string, emergencyOnly bool) (reserved, error) {
	var out reserved
	if !loginPattern.MatchString(login) {
		return out, nil
	}
	rows, err := a.db.Query(ctx, reserveAttempt, login, emergencyOnly)
	if err != nil {
		return reserved{}, fmt.Errorf("count the login attempt: %w", err)
	}
	var (
		id, stored *string // stored NULL: người không có mật khẩu (chỉ vào qua nhà cung cấp)
		lsn        string  // vị trí của bản ghi WAL; chỉ cần nó đã được viết
	)
	_, err = pgx.ForEachRow(rows, []any{&out.exists, &id, &stored, &out.totp, &lsn}, func() error { return nil })
	if err != nil {
		return reserved{}, fmt.Errorf("count the login attempt: %w", err)
	}
	if id != nil {
		out.id = *id
		if stored != nil {
			out.hash = PasswordHash(*stored)
		}
	}
	return out, nil
}

// denied ghi một lần mật khẩu bị từ chối. Tên không có thật chỉ thành "unknown": người ta hay gõ nhầm mật khẩu vào ô
// tên, và bảng kiểm toán không ai xoá được.
func (a *Authenticator) denied(ctx context.Context, action, login string, exists bool, from Origin) {
	actor := "unknown"
	if exists {
		actor = login
	}
	a.denials.Denied(ctx, login, audit.Entry{
		Actor: actor, Action: action, Object: actor, ClientIP: from.ClientIP, RequestID: from.RequestID,
	})
}

// create tạo phiên cho người id không có mã hai lớp, sau khi mật khẩu đã khớp với hash. Câu đầu của giao dịch ghi giờ
// vào và xoá số lần sai CHỈ khi băm vẫn y nguyên, người chưa bị khoá và vẫn chưa có mã; nó giữ khoá dòng tới COMMIT, nên đổi mật
// khẩu, khoá hay đăng ký mã chạy cùng lúc không chen vào giữa.
func (a *Authenticator) create(ctx context.Context, login, id string, hash PasswordHash, from Origin) (Session, error) {
	var s Session
	err := audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(ctx,
			`UPDATE siem.users SET failed_logins = 0, retry_at = NULL, last_login_at = now()
			WHERE user_id = $1 AND password_hash = $2 AND disabled_at IS NULL AND totp_secret IS NULL`,
			id, string(hash))
		if err != nil {
			return audit.Entry{}, fmt.Errorf("reset the login count: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, ErrDenied
		}
		var batch pgx.Batch
		pruneSessions(&batch, id)
		s, err = addSession(ctx, tx, &batch, id, from, noFactor, lifetime{})
		if err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Actor: login, Action: "auth.login", Object: login, Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
		}, nil
	})
	if err != nil {
		return Session{}, err
	}
	return s, nil
}

// pruneSessions thêm vào batch các câu dọn phiên của người id trước khi tạo phiên mới: phiên hết hạn, rồi phiên cũ
// nhất nếu đã đủ MaxSessions.
func pruneSessions(batch *pgx.Batch, id string) {
	batch.Queue("DELETE FROM siem.sessions WHERE user_id = $1 AND (expires_at <= now() OR last_seen_at <= now() - $2::interval)",
		id, SessionIdle)
	batch.Queue(`DELETE FROM siem.sessions WHERE token_sha256 IN
(SELECT token_sha256 FROM siem.sessions WHERE user_id = $1 ORDER BY created_at DESC, token_sha256 OFFSET $2)`,
		id, MaxSessions-1)
}

// factor nói phiên mới đã qua lớp thứ hai chưa, để ghi cột mfa_at.
type factor struct {
	passed bool
	at     time.Time // lúc đã qua; zero với passed là ngay bây giờ, theo giờ PostgreSQL
}

var (
	noFactor  = factor{}
	passedNow = factor{passed: true}
)

// lifetime là hạn của một phiên mới. Zero là SessionLife và không có mốc chặn.
type lifetime struct {
	life     time.Duration // zero là SessionLife
	notAfter time.Time     // phiên không sống quá mốc này; zero là không chặn
}

// addSession thêm câu tạo một phiên mới cho người id vào cuối batch, gửi cả batch trong tx và trả phiên đó. Gộp vào
// batch để việc dọn phiên cũ và phiên mới đi trong một vòng mạng. Token sinh ở đây, 256 bit ngẫu nhiên; bảng chỉ
// nhận SHA-256 của nó.
func addSession(ctx context.Context, tx pgx.Tx, batch *pgx.Batch, id string, from Origin, second factor, until lifetime) (Session, error) {
	s := Session{Token: newSecret()}
	sum := sha256.Sum256([]byte(s.Token))
	var at *time.Time
	if !second.at.IsZero() {
		at = &second.at
	}
	var ip *netip.Addr
	if addr := from.ClientIP.Unmap().WithZone(""); addr.IsValid() {
		ip = &addr
	}
	var notAfter *time.Time
	if !until.notAfter.IsZero() {
		notAfter = &until.notAfter
	}
	batch.Queue(`INSERT INTO siem.sessions (token_sha256, user_id, expires_at, client_ip, user_agent, mfa_at)
VALUES ($1, $2, least(now() + $3::interval, $8::timestamptz), $4, $5, CASE WHEN $6::boolean THEN coalesce($7::timestamptz, now()) END)
RETURNING expires_at`,
		sum[:], id, cmp.Or(until.life, SessionLife), ip, clipUserAgent(from.UserAgent), second.passed, at, notAfter).
		QueryRow(func(row pgx.Row) error { return row.Scan(&s.Expires) })
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return Session{}, fmt.Errorf("create the session: %w", err)
	}
	return s, nil
}

// clipUserAgent cắt tên trình duyệt cho vừa cột: tối đa 256 byte, UTF-8 đúng, không NUL. Chữ này do người gọi đặt, và
// PostgreSQL trả lỗi cho NUL, tức một header lạ sẽ làm hỏng cả lần đăng nhập.
func clipUserAgent(agent string) string {
	agent = strings.ReplaceAll(agent, "\x00", "")
	if len(agent) > maxUserAgent {
		agent = agent[:maxUserAgent]
	}
	return strings.ToValidUTF8(agent, "") // cắt theo byte có thể chẻ đôi một ký tự
}

// selectSession trả người của một phiên còn dùng được, cùng vai trò đang có lúc này, nên đổi vai trò hay khoá người
// có hiệu lực ngay (INV-09). Cột báo đã tới lúc ghi lại last_seen_at, rồi múi giờ của bản cài. Múi giờ lấy bằng câu con
// chứ không JOIN: bảng siem.install trống thì người vẫn vào được, chỉ thấy giờ UTC. Phiên mở bằng mật khẩu đầu chết
// cùng hạn của mật khẩu đó. Người có mã hai lớp chỉ dùng được phiên đã qua lớp đó (mfa_at). Cột cuối báo đã tới lúc
// hỏi lại nhà cung cấp về người đó (refresh.go).
const selectSession = `SELECT u.user_id, u.login, r.role_id, r.permissions, r.source_ids, r.builtin,
    s.last_seen_at <= now() - $3::interval, coalesce((SELECT time_zone FROM siem.install), ''), u.must_change_password,
    u.totp_secret IS NOT NULL, s.mfa_at, u.emergency, s.expires_at, s.created_at > now() - $4::interval,
    u.oidc_refresh_token IS NOT NULL AND coalesce(u.oidc_refresh_at <= now(), false)
FROM siem.sessions s JOIN siem.users u USING (user_id) JOIN siem.roles r USING (role_id)
WHERE s.token_sha256 = $1 AND s.expires_at > now() AND s.last_seen_at > now() - $2::interval AND u.disabled_at IS NULL
    AND (u.password_expires_at IS NULL OR u.password_expires_at > now())
    AND (u.totp_secret IS NULL OR s.mfa_at IS NOT NULL)`

// Session trả người của token. Token không có, hết hạn hay của người bị khoá: Principal zero và lỗi nil. Lỗi khác nil
// là không hỏi được, KHÔNG phải "chưa đăng nhập": người gọi không được bỏ cookie vì nó. Gọi ở mỗi yêu cầu do người
// làm; nó ghi lại giờ dùng gần nhất nên phiên sống tiếp.
func (a *Authenticator) Session(ctx context.Context, token logging.Secret) (Principal, error) {
	sum := sha256.Sum256([]byte(token))
	p, stale, err := a.current(ctx, sum[:])
	if err != nil || !stale {
		return p, err
	}
	// Hỏi lại nhà cung cấp có thể đã dùng hết hạn của yêu cầu, nên câu ghi giờ dùng cũng có hạn riêng.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterRefresh)
	defer cancel()
	if err := a.exec(ctx, "UPDATE siem.sessions SET last_seen_at = now() WHERE token_sha256 = $1", sum[:]); err != nil {
		return Principal{}, fmt.Errorf("keep the session: %w", err)
	}
	return p, nil
}

// Peek như Session nhưng không ghi giờ dùng gần nhất: cho yêu cầu do trang tự gửi theo đồng hồ (LLD 07 mục 3.4).
// Ghi lại ở đó thì một màn hình bỏ quên không bao giờ hết hạn vì không dùng.
func (a *Authenticator) Peek(ctx context.Context, token logging.Secret) (Principal, error) {
	sum := sha256.Sum256([]byte(token))
	p, _, err := a.current(ctx, sum[:])
	return p, err
}

// current là lookup kèm việc hỏi lại nhà cung cấp khi tới lúc; hỏi xong thì đọc lại phiên, vì phiên vừa có thể bị đóng
// hay người đó đổi vai trò. Đường thụ động (Peek) cũng đi qua đây: không thì một trang tự làm mới giữ được phiên của
// người đã bị khoá ở nhà cung cấp.
func (a *Authenticator) current(ctx context.Context, sum []byte) (Principal, bool, error) {
	p, stale, due, err := a.lookup(ctx, sum)
	if err != nil || !due || a.sso == nil {
		return p, stale, err
	}
	if err := a.recheck(ctx, p.UserID); err != nil {
		return Principal{}, false, fmt.Errorf("check with the identity provider: %w", err)
	}
	// Nhà cung cấp treo thì recheck đã đi hết hạn của yêu cầu. Đọc lại bằng ctx đó là hỏng, và đúng lúc nhà cung cấp
	// chết thì yêu cầu đầu tiên sau mỗi lượt hỏi trả lỗi cho một người đáng lẽ vẫn dùng được.
	again, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterRefresh)
	defer cancel()
	p, stale, _, err = a.lookup(again, sum)
	return p, stale, err
}

// lookup chạy câu tra phiên cho băm sum của một token. stale báo giờ dùng gần nhất đã cũ hơn sessionTouch, due báo đã
// tới lúc hỏi lại nhà cung cấp.
func (a *Authenticator) lookup(ctx context.Context, sum []byte) (p Principal, stale, due bool, err error) {
	rows, err := a.db.Query(ctx, selectSession, sum, SessionIdle, sessionTouch, freshFor)
	if err != nil {
		return Principal{}, false, false, fmt.Errorf("read the session: %w", err)
	}
	var (
		user            User
		roleID, zone    string
		stored, sources []string
		builtin, found  bool
		mfaAt           *time.Time
		expires         time.Time
		fresh           bool
	)
	_, err = pgx.ForEachRow(rows, []any{
		&user.ID, &user.Login, &roleID, &stored, &sources, &builtin, &stale, &zone,
		&user.MustChangePassword, &user.HasTOTP, &mfaAt, &user.Emergency, &expires, &fresh, &due,
	},
		func() error { found = true; return nil })
	if err != nil {
		return Principal{}, false, false, fmt.Errorf("read the session: %w", err)
	}
	if !found {
		return Principal{}, false, false, nil
	}
	user.NoSecondFactor = !user.HasTOTP && mfaAt == nil
	p = UserPrincipal(user, newRole(roleID, stored, sources, builtin))
	p.TimeZone = zone
	p.NoPassword = a.sso != nil && !user.Emergency
	p.fresh, p.expires = fresh, expires
	if mfaAt != nil {
		p.mfaAt = *mfaAt
	}
	return p, stale, due, nil
}

// Logout xoá phiên của token và ghi "auth.logout" trong cùng giao dịch. by là người của phiên đó. Phiên đã mất thì
// không làm gì và không lỗi. Lỗi pgdb.ErrCommitUnknown: không biết phiên đã bị xoá chưa.
func (a *Authenticator) Logout(ctx context.Context, token logging.Secret, by Principal, from Origin) error {
	sum := sha256.Sum256([]byte(token))
	return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		tag, err := tx.Exec(ctx, "DELETE FROM siem.sessions WHERE token_sha256 = $1 AND user_id = $2", sum[:], by.UserID)
		if err != nil {
			return audit.Entry{}, fmt.Errorf("delete the session: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return audit.Entry{}, audit.ErrNoChange
		}
		return audit.Entry{
			Actor: by.Actor, Action: "auth.logout", Object: by.Actor, Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
		}, nil
	})
}

// Check chạy thử câu tra phiên, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động.
func (a *Authenticator) Check(ctx context.Context) error {
	_, err := a.Session(ctx, "")
	return err
}

// exec chạy một câu không trả dòng. DB không có Exec vì Store không cần nó.
func (a *Authenticator) exec(ctx context.Context, sql string, args ...any) error {
	rows, err := a.db.Query(ctx, sql, args...)
	if err != nil {
		return err
	}
	rows.Close()
	return rows.Err()
}
