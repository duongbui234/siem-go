//go:build integration

package auth_test

import (
	"encoding/base32"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: như session_integration_test.go (auth.Authenticator trên PostgreSQL thật bằng siem_api), thêm một đồng hồ giả
// cho phần TOTP. Phiên, bước chờ và hạn của chúng vẫn theo giờ của PostgreSQL.

// clock là đồng hồ của TOTP trong bài: đứng yên tới khi bài đẩy nó.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

// Now trả giờ đang giữ.
func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance đẩy đồng hồ đi d.
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// newMFAWorld là newWorld có đồng hồ TOTP giả đứng ở một giờ tròn bước.
func newMFAWorld(t *testing.T) (world, *clock) {
	t.Helper()
	w := newWorld(t)
	c := &clock{now: time.Unix(1_800_000_000, 0)}
	w.authn.SetNow(c.Now)
	return w, c
}

// phone là cái điện thoại của một người đã đăng ký: khoá TOTP, các mã khôi phục và đồng hồ.
type phone struct {
	secret   []byte
	recovery []logging.Secret
	clock    *clock
}

// code trả mã của bước offset bước so với giờ hiện tại của đồng hồ.
func (p phone) code(offset int) logging.Secret {
	return logging.Secret(auth.TOTPCode(p.secret, p.clock.Now().Add(time.Duration(offset)*30*time.Second)))
}

// next đẩy đồng hồ sang bước mới rồi trả mã của bước đó, tức một mã chưa ai dùng.
func (p phone) next() logging.Secret {
	p.clock.Advance(30 * time.Second)
	return p.code(0)
}

// enrol đăng ký mã hai lớp cho người login, như họ làm ở /me với phiên token, rồi đẩy đồng hồ qua bước vừa dùng. Trả
// cái điện thoại và phiên mới.
func (w world) enrol(t *testing.T, c *clock, token logging.Secret) (phone, auth.Session) {
	t.Helper()
	who := w.who(t, token)
	enrolment, err := w.authn.BeginEnrolment(who)
	if err != nil {
		t.Fatalf("BeginEnrolment: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.Key)
	if err != nil || len(secret) != 20 {
		t.Fatalf("khoá %d byte, %v", len(secret), err)
	}
	p := phone{secret: secret, clock: c}
	session, codes, err := w.authn.Enrol(t.Context(), who, enrolment.Sealed, password, p.code(0), origin())
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}
	p.recovery = codes
	c.Advance(30 * time.Second)
	return p, session
}

// half đăng nhập bằng mật khẩu và trả token của bước chờ mã; dừng bài nếu người đó được phiên ngay.
func (w world) half(t *testing.T, login string) logging.Secret {
	t.Helper()
	in, err := w.authn.Login(t.Context(), login, password, "/alerts", origin())
	if err != nil {
		t.Fatalf("đăng nhập %s: %v", login, err)
	}
	if in.Pending == "" || in.Session.Token != "" {
		t.Fatalf("đăng nhập %s: %+v, muốn chờ mã", login, in)
	}
	return in.Pending
}

// code gửi một mã cho bước chờ step.
func (w world) code(t *testing.T, step, code logging.Secret) (auth.CodeLogin, error) {
	t.Helper()
	return w.authn.CompleteLogin(t.Context(), step, code, origin())
}

// failures trả số lần sai đang đếm cho login.
func (w world) failures(t *testing.T, login string) int {
	t.Helper()
	return w.count(t, "SELECT failed_logins FROM siem.users WHERE login = $1", login)
}

// TestTOTP_EnrolAndLogin: đăng ký xong thì mật khẩu chỉ cho một bước chờ, không cho phiên; mã đúng mới cho phiên, trang
// quay lại đúng chỗ; bí mật nằm trong bảng dưới dạng đã niêm; mỗi việc một dòng kiểm toán.
func TestTOTP_EnrolAndLogin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	first := w.login(t)
	p, fresh := w.enrol(t, c, first.Token)

	if len(p.recovery) != auth.RecoveryCodes {
		t.Errorf("%d mã khôi phục, muốn %d", len(p.recovery), auth.RecoveryCodes)
	}
	if w.who(t, first.Token).Known() {
		t.Error("phiên cũ còn sống sau khi đăng ký")
	}
	who := w.who(t, fresh.Token)
	if !who.HasTOTP || who.MustEnroll || !who.Allows(auth.AlertsRead) {
		t.Errorf("phiên mới = %+v", who)
	}
	var stored []byte
	if err := w.admin.QueryRow(ctx, "SELECT totp_secret FROM siem.users WHERE login = 'truc-1'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if len(stored) == 0 || slices.Equal(stored, p.secret) {
		t.Errorf("bí mật trong bảng %d byte, hay không được niêm", len(stored))
	}
	if n := w.count(t, "SELECT count(*) FROM siem.recovery_codes WHERE octet_length(code_sha256) = 32 AND used_at IS NULL"); n != auth.RecoveryCodes {
		t.Errorf("%d băm mã khôi phục", n)
	}

	step := w.half(t, "truc-1")
	if w.who(t, step).Known() {
		t.Error("bước chờ mã dùng được như một phiên")
	}
	done, err := w.code(t, step, p.code(0))
	if err != nil {
		t.Fatalf("mã đúng: %v", err)
	}
	if done.Next != "/alerts" {
		t.Errorf("Next = %q", done.Next)
	}
	if got := w.who(t, done.Session.Token); !got.Known() || got.MustEnroll || !got.Allows(auth.AlertsRead) {
		t.Errorf("phiên sau mã = %+v", got)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.sessions WHERE mfa_at IS NOT NULL"); n != 2 {
		t.Errorf("%d phiên đã qua hai lớp, muốn 2", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.login_steps"); n != 0 {
		t.Errorf("còn %d bước chờ sau khi vào", n)
	}
	for action, want := range map[string]int{"user.mfa_enrol": 1, "auth.login": 2} {
		if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = $1 AND result = 'ok' AND actor = 'truc-1'", action); n != want {
			t.Errorf("%d dòng %s, muốn %d", n, action, want)
		}
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'auth.login' AND detail LIKE '%totp%'"); n != 1 {
		t.Errorf("%d dòng đăng nhập nói đã dùng mã, muốn 1", n)
	}
	// Tìm lại quyền cho việc chạy nền: người đã đăng ký vẫn đủ quyền.
	if got, err := w.authn.Current(ctx, who.UserID, [16]byte{}); err != nil || !got.Allows(auth.AlertsRead) || got.MustEnroll {
		t.Errorf("Current = %+v, %v", got, err)
	}
}

// TestTOTP_ReplayRejected: một mã đã dùng không dùng lại được, kể cả ở một lượt đăng nhập mới, và hai yêu cầu mang cùng
// một mã tới cùng lúc thì đúng một cái vào được.
func TestTOTP_ReplayRejected(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)

	used := p.code(0)
	if _, err := w.code(t, w.half(t, "truc-1"), used); err != nil {
		t.Fatalf("lần đầu: %v", err)
	}
	for _, offset := range []int{0, -1} {
		if _, err := w.code(t, w.half(t, "truc-1"), p.code(offset)); !errors.Is(err, auth.ErrDenied) {
			t.Errorf("dùng lại mã của bước %d: %v, muốn ErrDenied", offset, err)
		}
		w.unlock(t)
	}

	for round := range 5 {
		a, b := w.half(t, "truc-1"), w.half(t, "truc-1")
		code := p.next()
		results := make(chan error, 2)
		var wg sync.WaitGroup
		for _, step := range []logging.Secret{a, b} {
			wg.Go(func() {
				_, err := w.authn.CompleteLogin(t.Context(), step, code, originFrom(round))
				results <- err
			})
		}
		wg.Wait()
		first, second := <-results, <-results
		if (first == nil) == (second == nil) {
			t.Fatalf("lượt %d: %v và %v, muốn đúng một lần vào", round, first, second)
		}
		if err := errors.Join(first, second); !errors.Is(err, auth.ErrDenied) {
			t.Errorf("lượt %d: lần thua là %v, muốn ErrDenied", round, err)
		}
		w.unlock(t)
	}
}

// TestTOTP_ClockSkew: mã của vài bước trước nói là lệch giờ; mã của tương lai thì không nói gì.
func TestTOTP_ClockSkew(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)
	c.Advance(10 * time.Minute)

	if _, err := w.code(t, w.half(t, "truc-1"), p.code(-4)); !errors.Is(err, auth.ErrClockSkew) || !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mã cũ 2 phút: %v, muốn ErrClockSkew", err)
	}
	w.unlock(t)
	if _, err := w.code(t, w.half(t, "truc-1"), p.code(4)); !errors.Is(err, auth.ErrDenied) || errors.Is(err, auth.ErrClockSkew) {
		t.Errorf("mã tương lai: %v, muốn ErrDenied trơn", err)
	}
}

// TestTOTP_PasswordDoesNotResetCount_T61: với người đã có mã, mật khẩu đúng KHÔNG xoá số lần sai. Nếu xoá, kẻ biết mật
// khẩu chỉ cần xen một lần đăng nhập giữa hai lần đoán mã là đoán không giới hạn.
func TestTOTP_PasswordDoesNotResetCount_T61(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)
	if n := w.failures(t, "truc-1"); n != 0 {
		t.Fatalf("đăng ký xong còn %d lần sai", n)
	}

	step := w.half(t, "truc-1")
	for i := range 2 {
		if _, err := w.code(t, step, "000000"); !errors.Is(err, auth.ErrDenied) {
			t.Fatalf("đoán %d: %v", i, err)
		}
		step = w.half(t, "truc-1")
	}
	// Hai lần đoán mã và ba lần mật khẩu đúng: năm lần giữ chỗ, chưa lần nào được xoá.
	if n := w.failures(t, "truc-1"); n != 5 {
		t.Errorf("số lần sai = %d, muốn 5", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'truc-1' AND retry_at > now()"); n != 1 {
		t.Error("chưa phải chờ sau 5 lần")
	}
	// Đang phải chờ thì mật khẩu đúng cũng không cho bước chờ mới, và mã đúng cũng chưa được kiểm.
	if _, err := w.authn.Login(t.Context(), "truc-1", password, "", origin()); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mật khẩu trong lúc chờ: %v", err)
	}
	if _, err := w.code(t, step, p.code(0)); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mã đúng trong lúc chờ: %v", err)
	}

	// Hết chờ, mã đúng: xoá số đếm. Mật khẩu đúng vẫn là một lần giữ chỗ, nên khi đã sai năm lần thì giữa mật khẩu và
	// mã còn một quãng chờ nữa (tối đa một phút, ngắn hơn hạn của bước chờ).
	wait := func() {
		t.Helper()
		if _, err := w.admin.Exec(t.Context(), "UPDATE siem.users SET retry_at = NULL"); err != nil {
			t.Fatal(err)
		}
	}
	wait()
	step = w.half(t, "truc-1")
	wait()
	if _, err := w.code(t, step, p.next()); err != nil {
		t.Fatalf("mã đúng sau khi hết chờ: %v", err)
	}
	if n := w.failures(t, "truc-1"); n != 0 {
		t.Errorf("vào rồi còn %d lần sai", n)
	}
}

// TestTOTP_GuessesSlowDown_T50: đoán mã đi cùng bộ đếm với đoán mật khẩu, theo tài khoản và theo địa chỉ, và để lại dấu
// trong kiểm toán có trần.
func TestTOTP_GuessesSlowDown_T50(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)
	step := w.half(t, "truc-1")

	var throttled *auth.ThrottledError
	guesses := 0
	for ; guesses < 40; guesses++ {
		w.unlock(t) // để riêng phép đếm theo địa chỉ còn lại
		if _, err := w.code(t, step, "000000"); errors.As(err, &throttled) {
			break
		} else if !errors.Is(err, auth.ErrDenied) {
			t.Fatalf("đoán %d: %v", guesses, err)
		}
	}
	if throttled == nil || guesses != 20 {
		t.Fatalf("địa chỉ phải chờ sau %d lần, muốn 20", guesses)
	}
	w.unlock(t)
	if _, err := w.authn.CompleteLogin(t.Context(), step, p.code(0), originFrom(1)); err != nil {
		t.Errorf("địa chỉ khác bị vạ lây: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'auth.code' AND result = 'denied' AND actor = 'truc-1'"); n < 1 || n > 6 {
		t.Errorf("%d dòng kiểm toán cho 20 lần đoán mã sai, muốn từ 1 tới 6 (có trần)", n)
	}
}

// TestTOTP_PendingSteps: tối đa ba bước chờ mỗi người, bước mới đẩy bước cũ nhất; bước quá 5 phút thì hết; bước chờ
// không tính vào trần phiên; khoá người hay đặt lại mật khẩu thì bước chờ chết theo.
func TestTOTP_PendingSteps(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)

	var steps []logging.Secret
	for range 4 {
		steps = append(steps, w.half(t, "truc-1"))
		w.unlock(t)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.login_steps"); n != 3 {
		t.Errorf("%d bước chờ, muốn 3", n)
	}
	if _, err := w.code(t, steps[0], p.code(0)); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("bước cũ nhất: %v, muốn ErrNoStep", err)
	}
	if n := w.failures(t, "truc-1"); n != 0 {
		t.Errorf("bước không có mà vẫn tính %d lần sai cho tài khoản", n)
	}

	if _, err := w.admin.Exec(ctx, "UPDATE siem.login_steps SET expires_at = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.code(t, steps[3], p.code(0)); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("bước hết hạn: %v, muốn ErrNoStep", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.login_steps"); n != 3 {
		t.Fatalf("còn %d dòng", n)
	}
	w.half(t, "truc-1")
	if n := w.count(t, "SELECT count(*) FROM siem.login_steps"); n != 1 {
		t.Errorf("bước hết hạn không được dọn: %d dòng", n)
	}

	if d := w.count(t, "SELECT round(extract(epoch FROM expires_at - created_at)) FROM siem.login_steps"); d != 300 {
		t.Errorf("bước chờ sống %d giây, muốn 300", d)
	}

	step := w.half(t, "truc-1")
	if _, err := w.store.SetDisabled(ctx, "truc-1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := w.code(t, step, p.next()); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("người bị khoá: %v, muốn ErrNoStep", err)
	}
	if _, err := w.store.SetDisabled(ctx, "truc-1", false); err != nil {
		t.Fatal(err)
	}
	step = w.half(t, "truc-1")
	hash, err := auth.HashPassword("truc-1", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.SetPassword(ctx, "truc-1", hash); err != nil {
		t.Fatal(err)
	}
	if _, err := w.code(t, step, p.next()); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("sau khi đặt lại mật khẩu: %v, muốn ErrNoStep", err)
	}
}

// TestTOTP_RecoveryCodesOnce: mã khôi phục thay được cho mã điện thoại, mỗi mã đúng một lần, gõ chữ thường cũng được.
func TestTOTP_RecoveryCodesOnce(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)

	done, err := w.code(t, w.half(t, "truc-1"), p.recovery[0])
	if err != nil {
		t.Fatalf("mã khôi phục: %v", err)
	}
	if !w.who(t, done.Session.Token).Allows(auth.AlertsRead) {
		t.Error("vào bằng mã khôi phục mà không có quyền")
	}
	if _, err := w.code(t, w.half(t, "truc-1"), p.recovery[0]); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("dùng lại: %v, muốn ErrDenied", err)
	}
	w.unlock(t)
	if _, err := w.code(t, w.half(t, "truc-1"), p.recovery[1]); err != nil {
		t.Errorf("mã thứ hai: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.recovery_codes WHERE used_at IS NOT NULL"); n != 2 {
		t.Errorf("%d mã đã đánh dấu dùng, muốn 2", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'auth.login' AND detail LIKE '%recovery%'"); n != 2 {
		t.Errorf("%d dòng đăng nhập bằng mã khôi phục, muốn 2", n)
	}
}

// TestTOTP_SecretStaysWithItsUser: chép ô bí mật của người này sang người khác thì không mở được, nên người sửa được
// bảng mà không có khoá bản cài không chuyển được mã sang tài khoản mình.
func TestTOTP_SecretStaysWithItsUser(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)
	hash, err := auth.HashPassword("truc-2", password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.CreateUser(ctx, "truc-2", auth.RoleAnalyst, hash); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.Exec(ctx, `UPDATE siem.users SET totp_secret = (SELECT totp_secret FROM siem.users WHERE login = 'truc-1') WHERE login = 'truc-2'`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.code(t, w.half(t, "truc-2"), p.code(0)); err == nil || errors.Is(err, auth.ErrDenied) {
		t.Errorf("= %v, muốn lỗi mở bí mật (không phải một lần đoán sai)", err)
	}
}

// TestTOTP_AdminMustEnrol: quản trị chưa đăng ký thì phiên không có quyền nào, khoá API của họ cũng chưa chạy; đăng ký
// xong thì cả hai chạy. Người thường không bị ép.
func TestTOTP_AdminMustEnrol(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	create(t, w.store, "sep", auth.RoleAdmin)
	hash, err := auth.HashPassword("sep", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.SetPassword(ctx, "sep", hash); err != nil {
		t.Fatal(err)
	}
	key, _, err := w.store.CreateKey(ctx, "sep", "bot", []auth.Permission{auth.AlertsRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	in, err := w.authn.Login(ctx, "sep", password, "", origin())
	if err != nil || in.Session.Token == "" || in.Pending != "" {
		t.Fatalf("đăng nhập quản trị chưa có mã = %+v, %v", in, err)
	}
	who := w.who(t, in.Session.Token)
	if !who.MustEnroll || who.HasTOTP || who.Allows(auth.AlertsRead) || who.Allows(auth.UsersWrite) || !who.Allows(auth.SignedIn) {
		t.Errorf("quản trị chưa đăng ký = %+v", who)
	}
	if got, err := w.authn.Key(ctx, key); err != nil || got.Known() {
		t.Errorf("khoá của quản trị chưa đăng ký = %+v, %v; muốn như khoá lạ", got, err)
	}
	keys, err := w.store.Keys(ctx, "sep")
	if err != nil || len(keys) != 1 {
		t.Fatalf("Keys: %v %v", keys, err)
	}
	if got, err := w.authn.Current(ctx, who.UserID, keys[0].ID); err != nil || got.Known() {
		t.Errorf("Current bằng khoá = %+v, %v; muốn không ai", got, err)
	}
	if got, err := w.authn.Current(ctx, who.UserID, [16]byte{}); err != nil || got.Allows(auth.AlertsRead) {
		t.Errorf("Current của người chưa đăng ký = %+v, %v; muốn không quyền", got, err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.api_keys WHERE last_used_at IS NOT NULL"); n != 0 {
		t.Error("khoá bị từ chối mà vẫn ghi giờ dùng")
	}

	enrolment, err := w.authn.BeginEnrolment(who)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.Key)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _, err := w.authn.Enrol(ctx, who, enrolment.Sealed, password, logging.Secret(auth.TOTPCode(secret, c.Now())), origin())
	if err != nil {
		t.Fatalf("Enrol: %v", err)
	}
	if got := w.who(t, fresh.Token); got.MustEnroll || !got.Allows(auth.UsersWrite) {
		t.Errorf("sau khi đăng ký = %+v", got)
	}
	if got, err := w.authn.Key(ctx, key); err != nil || !got.Allows(auth.AlertsRead) {
		t.Errorf("khoá sau khi đăng ký = %+v, %v", got, err)
	}

	// Người thường lên quản trị: phiên đang mở mất quyền tới khi đăng ký (INV-09).
	s := w.login(t)
	if _, err := w.store.SetRole(ctx, "truc-1", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	if got := w.who(t, s.Token); !got.MustEnroll || got.Allows(auth.AlertsRead) {
		t.Errorf("vừa lên quản trị = %+v", got)
	}
}

// TestTOTP_EnrolRefused: sai mật khẩu, sai mã, ô niêm cũ hay của người khác, đã đăng ký rồi, còn mật khẩu đầu, hay đi
// bằng khoá API: không ai được gắn mã, và bí mật không bao giờ được cất.
func TestTOTP_EnrolRefused(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	who := w.who(t, w.login(t).Token)
	enrolment, err := w.authn.BeginEnrolment(who)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrolment.Key)
	if err != nil {
		t.Fatal(err)
	}
	code := func() logging.Secret { return logging.Secret(auth.TOTPCode(secret, c.Now())) }
	stranger := auth.UserPrincipal(auth.User{ID: [16]byte{1}, Login: "truc-2"}, auth.NewRole(auth.RoleViewer, nil, nil, true))
	theirs, err := w.authn.BeginEnrolment(stranger)
	if err != nil {
		t.Fatal(err)
	}
	mustChange := who
	mustChange.MustChangePassword = true
	byKey := who
	byKey.KeyID = [16]byte{2}

	for name, tt := range map[string]struct {
		by       auth.Principal
		sealed   string
		password logging.Secret
		code     logging.Secret
		want     error
	}{
		"sai mật khẩu":     {who, enrolment.Sealed, "mot cau khac khong dung", code(), auth.ErrDenied},
		"sai mã":           {who, enrolment.Sealed, password, "000000", auth.ErrDenied},
		"mã cũ":            {who, enrolment.Sealed, password, logging.Secret(auth.TOTPCode(secret, c.Now().Add(-2*time.Minute))), auth.ErrClockSkew},
		"ô của người khác": {who, theirs.Sealed, password, code(), auth.ErrEnrolExpired},
		"ô bị sửa":         {who, "khong-phai-o-niem", password, code(), auth.ErrEnrolExpired},
		"còn mật khẩu đầu": {mustChange, enrolment.Sealed, password, code(), auth.ErrCannotGrant},
		"đi bằng khoá":     {byKey, enrolment.Sealed, password, code(), auth.ErrCannotGrant},
	} {
		if _, _, err := w.authn.Enrol(ctx, tt.by, tt.sealed, tt.password, tt.code, origin()); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, muốn %v", name, err, tt.want)
		}
		w.unlock(t)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE totp_secret IS NOT NULL"); n != 0 {
		t.Fatal("một lần bị từ chối vẫn gắn mã")
	}

	c.Advance(10*time.Minute + time.Second)
	if _, _, err := w.authn.Enrol(ctx, who, enrolment.Sealed, password, code(), origin()); !errors.Is(err, auth.ErrEnrolExpired) {
		t.Errorf("ô quá 10 phút: %v", err)
	}
	if _, err := w.authn.ResumeEnrolment(who, enrolment.Sealed); !errors.Is(err, auth.ErrEnrolExpired) {
		t.Errorf("mở lại ô quá hạn: %v", err)
	}

	_, fresh := w.enrol(t, c, w.login(t).Token)
	again, err := w.authn.BeginEnrolment(w.who(t, fresh.Token))
	if !errors.Is(err, auth.ErrEnrolled) {
		t.Errorf("đã đăng ký mà xin đăng ký tiếp = %+v, %v", again, err)
	}
	if _, _, err := w.authn.Enrol(ctx, who, theirs.Sealed, password, "000000", origin()); err == nil {
		t.Error("gắn mã lần hai")
	}
}

// TestTOTP_Remove: gỡ mã cần mật khẩu và một mã; gỡ xong thì mọi phiên và mã khôi phục chết, người đó đăng nhập bằng
// mật khẩu như cũ, và quản trị bị ép đăng ký lại ngay.
func TestTOTP_Remove(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	p, session := w.enrol(t, c, w.login(t).Token)
	if _, err := w.store.SetRole(ctx, "truc-1", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	other := w.half(t, "truc-1")
	w.unlock(t)
	who := w.who(t, session.Token)

	for name, tt := range map[string]struct {
		password, code logging.Secret
	}{
		"sai mật khẩu": {"mot cau khac khong dung", p.code(0)},
		"sai mã":       {password, "000000"},
		"mã đã dùng":   {password, p.code(-1)},
	} {
		if _, err := w.authn.RemoveTOTP(ctx, who, tt.password, tt.code, origin()); !errors.Is(err, auth.ErrDenied) {
			t.Errorf("%s: %v, muốn ErrDenied", name, err)
		}
		w.unlock(t)
	}

	fresh, err := w.authn.RemoveTOTP(ctx, who, password, p.code(0), origin())
	if err != nil {
		t.Fatalf("gỡ: %v", err)
	}
	if w.who(t, session.Token).Known() {
		t.Error("phiên cũ còn sống sau khi gỡ")
	}
	got := w.who(t, fresh.Token)
	if got.HasTOTP || !got.MustEnroll || got.Allows(auth.UsersWrite) {
		t.Errorf("quản trị sau khi gỡ = %+v, muốn phải đăng ký lại", got)
	}
	for table, sql := range map[string]string{
		"recovery_codes": "SELECT count(*) FROM siem.recovery_codes",
		"login_steps":    "SELECT count(*) FROM siem.login_steps",
	} {
		if n := w.count(t, sql); n != 0 {
			t.Errorf("%s còn %d dòng", table, n)
		}
	}
	if _, err := w.code(t, other, p.next()); !errors.Is(err, auth.ErrNoStep) {
		t.Errorf("bước chờ từ trước khi gỡ: %v", err)
	}
	if _, err := w.authn.RemoveTOTP(ctx, got, password, p.code(0), origin()); !errors.Is(err, auth.ErrNotEnrolled) {
		t.Errorf("gỡ khi không có: %v, muốn ErrNotEnrolled", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'user.mfa_remove' AND result = 'ok'"); n != 1 {
		t.Errorf("%d dòng gỡ mã, muốn 1", n)
	}
}

// TestTOTP_ChangePasswordKeepsFactor: đổi mật khẩu của người đã có mã thì phiên mới vẫn là phiên đã qua hai lớp, không
// phải một phiên chết ngay vì thiếu mfa_at.
func TestTOTP_ChangePasswordKeepsFactor(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c := newMFAWorld(t)
	_, session := w.enrol(t, c, w.login(t).Token)
	const next logging.Secret = "cau moi hoan toan khac cu" //nolint:gosec // G101: mật khẩu bịa của bài thử
	fresh, err := w.authn.ChangePassword(ctx, w.who(t, session.Token), password, next, origin())
	if err != nil {
		t.Fatalf("đổi mật khẩu: %v", err)
	}
	if got := w.who(t, fresh.Token); !got.Allows(auth.AlertsRead) || !got.HasTOTP {
		t.Errorf("phiên sau khi đổi = %+v", got)
	}
	in, err := w.authn.Login(ctx, "truc-1", next, "", origin())
	if err != nil || in.Pending == "" {
		t.Errorf("đăng nhập bằng mật khẩu mới = %+v, %v; vẫn phải hỏi mã", in, err)
	}
}

// TestTOTP_SessionWithoutFactorIsDead: phiên không qua lớp thứ hai của người có mã thì không dùng được, dù có cách nào
// nó tới được bảng.
func TestTOTP_SessionWithoutFactorIsDead(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	_, session := w.enrol(t, c, w.login(t).Token)
	if _, err := w.admin.Exec(t.Context(), "UPDATE siem.sessions SET mfa_at = NULL"); err != nil {
		t.Fatal(err)
	}
	if got := w.who(t, session.Token); got.Known() {
		t.Errorf("phiên thiếu lớp hai = %+v", got)
	}
}

// TestTOTP_HostileNext: đường quay lại đi từ địa chỉ mà người khác gửi được. Quá dài, không phải UTF-8 hay có byte NUL
// thì bị bỏ, người vẫn đăng nhập được; đường bình thường được giữ nguyên.
func TestTOTP_HostileNext(t *testing.T) {
	t.Parallel()
	w, c := newMFAWorld(t)
	p, _ := w.enrol(t, c, w.login(t).Token)
	for name, tt := range map[string]struct{ next, want string }{
		"bình thường":      {"/search?q=a", "/search?q=a"},
		"quá dài":          {"/search?q=" + strings.Repeat("a", 4096), ""},
		"không phải UTF-8": {"/search?q=\xff", ""},
		"có NUL":           {"/search?q=\x00", ""},
	} {
		w.unlock(t)
		in, err := w.authn.Login(t.Context(), "truc-1", password, tt.next, origin())
		if err != nil {
			t.Errorf("%s: đăng nhập: %v", name, err)
			continue
		}
		done, err := w.code(t, in.Pending, p.next())
		if err != nil || done.Next != tt.want {
			t.Errorf("%s: Next = %q, %v; muốn %q", name, done.Next, err, tt.want)
		}
	}
}
