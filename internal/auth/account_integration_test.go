//go:build integration

package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: những việc người đang đăng nhập làm với tài khoản của mình (LLD 07 mục 3.5, 3.7), trên PostgreSQL thật.

// newPassword là mật khẩu mới trong các bài này.
const newPassword logging.Secret = "con meo nho ngu tren mai nha" //nolint:gosec // G101: mật khẩu bịa của bài thử

// signIn đăng nhập truc-1 và trả cả phiên lẫn người của nó.
func (w world) signIn(t *testing.T) (auth.Session, auth.Principal) {
	t.Helper()
	s := w.login(t)
	return s, w.who(t, s.Token)
}

// TestAccount_ChangePassword: đổi mật khẩu đúng cách thì mọi phiên cũ đóng, người đổi nhận token mới, mật khẩu cũ
// hết dùng được, và kiểm toán có một dòng không mang mật khẩu nào.
func TestAccount_ChangePassword(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)
	mine, me := w.signIn(t)
	other := w.login(t)

	fresh, err := w.authn.ChangePassword(ctx, me, password, newPassword, origin())
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if fresh.Token == mine.Token || time.Until(fresh.Expires) < auth.SessionLife-time.Minute {
		t.Errorf("phiên mới = %v", fresh.Expires)
	}
	for name, token := range map[string]logging.Secret{"phiên đang dùng": mine.Token, "phiên khác": other.Token} {
		if w.who(t, token).Known() {
			t.Errorf("%s còn sống sau khi đổi mật khẩu", name)
		}
	}
	if got := w.who(t, fresh.Token); got.Actor != "truc-1" {
		t.Errorf("token mới là %q", got.Actor)
	}
	if _, err := w.authn.Login(ctx, "truc-1", password, "", originFrom(1)); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("mật khẩu cũ: %v", err)
	}
	if _, err := w.authn.Login(ctx, "truc-1", newPassword, "", originFrom(2)); err != nil {
		t.Errorf("mật khẩu mới: %v", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'user.password' AND result = 'ok' AND actor = 'truc-1' AND object = 'truc-1'"); n != 1 {
		t.Errorf("%d dòng user.password, muốn 1", n)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.audit_log WHERE detail LIKE '%meo nho%' OR detail LIKE '%mot cau%'"); n != 0 {
		t.Error("kiểm toán chép mật khẩu")
	}
}

// holdWait khẳng định tài khoản login đang mang một mốc phải chờ, rồi kéo mốc đó ra xa. Lần chờ đầu chỉ dài 1 giây,
// ngắn hơn một lần băm mật khẩu trên máy chạy chậm, nên bài hỏi "đang phải chờ thì sao" mà không kéo ra là đang đo tốc
// độ máy (CI đỏ ngày 30/12/2026). Điều kiện retry_at IS NOT NULL giữ cho bài vẫn đỏ khi sai nhiều mà không phải chờ.
func (w *world) holdWait(t *testing.T, login string) {
	t.Helper()
	tag, err := w.admin.Exec(t.Context(),
		"UPDATE siem.users SET retry_at = now() + interval '1 hour' WHERE login = $1 AND retry_at IS NOT NULL", login)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("tài khoản %s chưa phải chờ", login)
	}
}

// TestAccount_ChangePasswordRefused: mật khẩu mới không đạt luật thì không đụng gì; gõ sai mật khẩu cũ thì tính vào số
// lần sai như đăng nhập sai, có dòng "denied", và sau 5 lần thì cả mật khẩu đúng cũng phải chờ (T-50).
func TestAccount_ChangePasswordRefused(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)
	mine, me := w.signIn(t)

	if _, err := w.authn.ChangePassword(ctx, me, password, "ngan qua", origin()); !errors.Is(err, auth.ErrBadPassword) {
		t.Errorf("mật khẩu ngắn: %v", err)
	}
	if n := w.count(t, "SELECT failed_logins FROM siem.users WHERE login = 'truc-1'"); n != 0 {
		t.Errorf("mật khẩu mới sai luật làm tăng số lần sai: %d", n)
	}

	for i := range 5 {
		if _, err := w.authn.ChangePassword(ctx, me, "mot cau doan sai hoan toan", newPassword, origin()); !errors.Is(err, auth.ErrDenied) {
			t.Fatalf("lần %d: %v", i+1, err)
		}
	}
	w.holdWait(t, "truc-1")
	if _, err := w.authn.ChangePassword(ctx, me, password, newPassword, origin()); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("đúng mật khẩu cũ lúc đang phải chờ: %v", err)
	}
	if !w.who(t, mine.Token).Known() {
		t.Error("lần bị từ chối đóng mất phiên")
	}
	rows, err := audit.List(ctx, w.admin, 100)
	if err != nil {
		t.Fatal(err)
	}
	denied := 0
	for _, r := range rows {
		if r.Action == "user.password" && r.Result == audit.Denied && r.Actor == "truc-1" {
			denied++
		}
	}
	if denied != 5 { // lần thứ 6 vào dòng tổng của cặp
		t.Errorf("%d dòng denied, muốn 5", denied)
	}
}

// TestAccount_Sessions: người ta thấy đúng những phiên còn sống của mình, phiên đang dùng đứng đầu; đóng phiên khác
// thì chỉ còn phiên này, và lần đóng không đóng gì thì không có dòng kiểm toán.
func TestAccount_Sessions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)
	old := w.login(t)
	mine, me := w.signIn(t)
	dead := w.login(t)
	if _, err := w.admin.Exec(ctx, "UPDATE siem.sessions SET last_seen_at = now() - interval '61 minutes' WHERE token_sha256 = sha256($1::bytea)", []byte(dead.Token)); err != nil {
		t.Fatal(err)
	}

	list, err := w.authn.Sessions(ctx, mine.Token, me)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	if len(list) != 2 || !list[0].Current || list[1].Current {
		t.Fatalf("phiên = %+v, muốn 2 phiên còn sống, phiên này đứng đầu", list)
	}
	if list[0].ClientIP.String() != "203.0.113.9" || list[0].UserAgent != "bai-thu" || list[0].Created.IsZero() || list[0].LastSeen.IsZero() {
		t.Errorf("phiên này = %+v", list[0])
	}

	for range 2 {
		if err := w.authn.CloseOtherSessions(ctx, mine.Token, me, origin()); err != nil {
			t.Fatalf("CloseOtherSessions: %v", err)
		}
	}
	if w.who(t, old.Token).Known() || !w.who(t, mine.Token).Known() {
		t.Error("muốn chỉ còn phiên đang dùng")
	}
	// Đóng cả phiên đã hết hạn còn nằm trong bảng: 2 phiên khác.
	if n := w.count(t, `SELECT count(*) FROM siem.audit_log WHERE action = 'auth.close_sessions' AND actor = 'truc-1' AND detail = '{"closed":2}'`); n != 1 {
		t.Errorf("%d dòng auth.close_sessions, muốn 1", n)
	}
}

// TestAccount_UserAgentClipped: tên trình duyệt do người gọi đặt được cắt ở 256 byte, vẫn là UTF-8 đúng dù chỗ cắt
// rơi giữa một chữ, và NUL không làm hỏng lần đăng nhập.
func TestAccount_UserAgentClipped(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	from := origin()
	from.UserAgent = "a\x00" + strings.Repeat("ộ", 100) // "ộ" 3 byte: byte thứ 256 nằm giữa một chữ
	in, err := w.authn.Login(t.Context(), "truc-1", password, "", from)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	s := in.Session
	list, err := w.authn.Sessions(t.Context(), s.Token, w.who(t, s.Token))
	if err != nil || len(list) != 1 {
		t.Fatalf("Sessions = %v, %v", list, err)
	}
	if got, want := list[0].UserAgent, "a"+strings.Repeat("ộ", 85); got != want || len(got) != 256 || !utf8.ValidString(got) {
		t.Errorf("User-Agent = %d byte %q", len(got), got)
	}
}
