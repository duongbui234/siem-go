//go:build integration

package auth_test

import (
	"context"
	"encoding/base32"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: auth.Authenticator trên PostgreSQL thật bằng siem_api, với một hàm báo giả thay cho hộp thư chờ của notify, và
// auth.Store bằng tài khoản quản trị như siemctl dùng. Hàm báo thật có bài riêng ở gói app.

// alarmLog ghi lại mỗi lần hàm báo được gọi. Dùng được từ nhiều goroutine.
type alarmLog struct {
	mu   sync.Mutex
	uses []auth.EmergencyUse
	// sessions là số phiên của người đó mà giao dịch đang báo nhìn thấy: khác 0 nghĩa là báo chạy trong đúng giao dịch
	// vừa tạo phiên, chưa COMMIT.
	sessions []int
	// broken làm hàm báo hỏng theo cách xấu nhất: một câu SQL sai, làm PostgreSQL huỷ giao dịch đang chạy.
	broken bool
}

// raise là auth.Alarm của bài.
func (l *alarmLog) raise(ctx context.Context, tx pgx.Tx, use auth.EmergencyUse) error {
	if l.broken {
		_, err := tx.Exec(ctx, "INSERT INTO siem.khong_co_bang_nay DEFAULT VALUES")
		return err
	}
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM siem.sessions s JOIN siem.users u ON u.user_id = s.user_id
		WHERE u.login = $1`, use.Login).Scan(&n)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.uses, l.sessions = append(l.uses, use), append(l.sessions, n)
	return nil
}

// calls trả số lần đã báo.
func (l *alarmLog) calls() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.uses)
}

// emergencyWorld là newMFAWorld thêm một tài khoản khẩn cấp "khan-cap" tạo như siemctl tạo, và một Authenticator có
// hàm báo giả. Trả cả bộ thứ được in ra lúc tạo, và cái điện thoại cầm khoá đó.
func emergencyWorld(t *testing.T) (world, *clock, *alarmLog, auth.EmergencyKit, phone) {
	t.Helper()
	w, c := newMFAWorld(t)
	alarms := &alarmLog{}
	w.authn = auth.NewAuthenticator(w.api, audit.NewFolder(audit.Writer(w.api), slog.New(slog.DiscardHandler)), installKey(t),
		alarms.raise)
	w.authn.SetNow(c.Now)
	kit, err := auth.NewEmergencyKit("khan-cap")
	if err != nil {
		t.Fatalf("NewEmergencyKit: %v", err)
	}
	if _, err := w.store.CreateEmergency(t.Context(), "khan-cap", kit, installKey(t)); err != nil {
		t.Fatalf("CreateEmergency: %v", err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(kit.TOTPKey.Reveal())
	if err != nil {
		t.Fatalf("khoá base32: %v", err)
	}
	return w, c, alarms, kit, phone{secret: secret, recovery: kit.RecoveryCodes, clock: c}
}

// signInEmergency đi hết hai bước đăng nhập của khan-cap bằng code, dừng bài nếu bước mật khẩu cho phiên ngay.
func signInEmergency(t *testing.T, w world, kit auth.EmergencyKit, code logging.Secret) (auth.CodeLogin, error) {
	t.Helper()
	in, err := w.authn.Login(t.Context(), "khan-cap", kit.Password, "", origin())
	if err != nil {
		t.Fatalf("mật khẩu: %v", err)
	}
	if in.Pending == "" || in.Session.Token != "" {
		t.Fatalf("mật khẩu đúng cho %+v, muốn chờ mã", in)
	}
	return w.code(t, in.Pending, code)
}

// detail trả cột detail của dòng kiểm toán mới nhất mang action.
func detail(t *testing.T, w world, action string) string {
	t.Helper()
	var out string
	err := w.admin.QueryRow(t.Context(), "SELECT detail FROM siem.audit_log WHERE action = $1 ORDER BY seq DESC LIMIT 1", action).Scan(&out)
	if err != nil {
		t.Fatalf("dòng %s: %v", action, err)
	}
	return out
}

// TestEmergency_KitSignsIn_T62: bộ in ra lúc tạo vào được và chỉ vào được qua hai lớp; mỗi lần vào, bằng mã sáu số hay
// mã khôi phục, là một lần báo trong đúng giao dịch tạo phiên, một dòng kiểm toán nói là khẩn cấp, và giờ vào được ghi.
func TestEmergency_KitSignsIn_T62(t *testing.T) {
	t.Parallel()
	w, c, alarms, kit, p := emergencyWorld(t)

	if len(kit.Password.Reveal()) != auth.EmergencyPasswordLen {
		t.Errorf("mật khẩu %d ký tự, muốn %d", len(kit.Password.Reveal()), auth.EmergencyPasswordLen)
	}
	if len(kit.RecoveryCodes) != auth.RecoveryCodes {
		t.Errorf("%d mã khôi phục, muốn %d", len(kit.RecoveryCodes), auth.RecoveryCodes)
	}
	if !strings.HasPrefix(kit.URL.Reveal(), "otpauth://totp/") || !strings.Contains(kit.URL.Reveal(), kit.TOTPKey.Reveal()) {
		t.Errorf("URL otpauth không mang khoá")
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'khan-cap' AND emergency AND role_id = 'admin' AND NOT must_change_password AND password_expires_at IS NULL AND last_login_at IS NULL AND totp_secret IS NOT NULL"); n != 1 {
		t.Error("dòng người của tài khoản khẩn cấp không đúng dạng")
	}
	var stored []byte
	if err := w.admin.QueryRow(t.Context(), "SELECT totp_secret FROM siem.users WHERE login = 'khan-cap'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if slices.Equal(stored, p.secret) {
		t.Error("khoá TOTP cất trần")
	}

	// Mã sai: không vào, không báo.
	if _, err := signInEmergency(t, w, kit, "000000"); !errors.Is(err, auth.ErrDenied) {
		t.Fatalf("mã sai: %v", err)
	}
	if alarms.calls() != 0 {
		t.Fatal("báo cho một lần không vào được")
	}

	done, err := signInEmergency(t, w, kit, p.code(0))
	if err != nil {
		t.Fatalf("mã đúng: %v", err)
	}
	if got := w.who(t, done.Session.Token); !got.Known() || got.MustEnroll || !got.Allows(auth.UsersWrite) {
		t.Errorf("phiên khẩn cấp = %+v", got)
	}
	c.Advance(30 * time.Second)
	if _, err := signInEmergency(t, w, kit, p.recovery[0]); err != nil {
		t.Fatalf("mã khôi phục: %v", err)
	}
	if alarms.calls() != 2 {
		t.Fatalf("%d lần báo, muốn 2", alarms.calls())
	}
	for i, use := range alarms.uses {
		if use.Login != "khan-cap" || use.ClientIP != origin().ClientIP {
			t.Errorf("lần báo %d: %+v", i, use)
		}
		if alarms.sessions[i] != i+1 {
			t.Errorf("lần báo %d thấy %d phiên, muốn %d: không chạy trong giao dịch tạo phiên", i, alarms.sessions[i], i+1)
		}
	}
	if got := detail(t, w, "auth.login"); !strings.Contains(got, `"emergency"`) || strings.Contains(got, "alarm") {
		t.Errorf("chi tiết dòng đăng nhập = %s", got)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'khan-cap' AND last_login_at > now() - interval '1 minute'"); n != 1 {
		t.Error("không ghi giờ vào")
	}
}

// TestEmergency_BrokenAlarmStillLetsIn_T62: hàm báo hỏng giữa giao dịch thì người vẫn vào được, và dòng kiểm toán nói
// là tin không xếp được.
func TestEmergency_BrokenAlarmStillLetsIn_T62(t *testing.T) {
	t.Parallel()
	w, _, alarms, kit, p := emergencyWorld(t)
	alarms.broken = true

	done, err := signInEmergency(t, w, kit, p.code(0))
	if err != nil {
		t.Fatalf("đăng nhập khi hàm báo hỏng: %v", err)
	}
	if got := w.who(t, done.Session.Token); !got.Known() {
		t.Error("phiên không dùng được")
	}
	if got := detail(t, w, "auth.login"); !strings.Contains(got, `"alarm"`) || !strings.Contains(got, "failed") {
		t.Errorf("chi tiết dòng đăng nhập = %s, muốn nói tin không xếp được", got)
	}
}

// TestEmergency_OnlyItRaisesTheAlarm: người thường đăng nhập, có hay không có mã hai lớp, không báo gì, và vẫn được ghi
// giờ vào.
func TestEmergency_OnlyItRaisesTheAlarm(t *testing.T) {
	t.Parallel()
	w, c, alarms, _, _ := emergencyWorld(t)

	s := w.login(t)
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'truc-1' AND last_login_at IS NOT NULL"); n != 1 {
		t.Error("đăng nhập bằng mật khẩu không ghi giờ vào")
	}
	if _, err := w.admin.Exec(t.Context(), "UPDATE siem.users SET last_login_at = NULL"); err != nil {
		t.Fatal(err)
	}
	p, _ := w.enrol(t, c, s.Token)
	if _, err := w.code(t, w.half(t, "truc-1"), p.code(0)); err != nil {
		t.Fatal(err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'truc-1' AND last_login_at IS NOT NULL"); n != 1 {
		t.Error("đăng nhập hai lớp không ghi giờ vào")
	}
	if alarms.calls() != 0 {
		t.Errorf("%d lần báo cho người thường", alarms.calls())
	}
	if got := detail(t, w, "auth.login"); strings.Contains(got, "emergency") {
		t.Errorf("người thường mà ghi khẩn cấp: %s", got)
	}
}

// TestEmergency_KeepsItsShape_T62: tài khoản khẩn cấp không đổi được vai trò, không tạo được khoá API, và không gỡ được
// mã hai lớp, cả từ siemctl lẫn từ trang của chính nó; đổi mật khẩu thì được.
func TestEmergency_KeepsItsShape_T62(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, c, _, kit, p := emergencyWorld(t)
	done, err := signInEmergency(t, w, kit, p.code(0))
	if err != nil {
		t.Fatal(err)
	}
	who := w.who(t, done.Session.Token)

	for _, role := range []string{auth.RoleAnalyst, auth.RoleViewer} {
		if _, err := w.store.SetRole(ctx, "khan-cap", role); !errors.Is(err, auth.ErrEmergency) {
			t.Errorf("đổi sang %s: %v, muốn ErrEmergency", role, err)
		}
	}
	if previous, err := w.store.SetRole(ctx, "khan-cap", auth.RoleAdmin); err != nil || previous != auth.RoleAdmin {
		t.Errorf("đặt lại đúng vai trò đang có: %q, %v", previous, err)
	}
	if _, _, err := w.store.CreateKey(ctx, "khan-cap", "cua-sau", []auth.Permission{auth.AlertsRead}, time.Hour); !errors.Is(err, auth.ErrEmergency) {
		t.Errorf("tạo khoá: %v, muốn ErrEmergency", err)
	}
	if _, err := w.store.RemoveTOTP(ctx, "khan-cap"); !errors.Is(err, auth.ErrEmergency) {
		t.Errorf("siemctl gỡ mã: %v, muốn ErrEmergency", err)
	}
	c.Advance(30 * time.Second)
	if _, err := w.authn.RemoveTOTP(ctx, who, kit.Password, p.code(0), origin()); !errors.Is(err, auth.ErrEmergency) {
		t.Errorf("gỡ mã trên trang: %v, muốn ErrEmergency", err)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.users WHERE login = 'khan-cap' AND role_id = 'admin' AND totp_secret IS NOT NULL"); n != 1 {
		t.Error("tài khoản khẩn cấp đã đổi")
	}
	if n := w.count(t, "SELECT count(*) FROM siem.recovery_codes"); n != auth.RecoveryCodes {
		t.Errorf("%d mã khôi phục, muốn còn đủ %d", n, auth.RecoveryCodes)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.api_keys"); n != 0 {
		t.Errorf("%d khoá", n)
	}
	users, err := w.store.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Emergency != (u.Login == "khan-cap") {
			t.Errorf("%s: Emergency = %v", u.Login, u.Emergency)
		}
	}
	hash, err := auth.HashPassword("khan-cap", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.SetPassword(ctx, "khan-cap", hash); err != nil {
		t.Errorf("đổi mật khẩu: %v", err)
	}
}

// TestEmergency_NotTheLastAdmin: tài khoản khẩn cấp không được tính là quản trị còn lại, nên không thay được người quản
// trị thường cuối cùng; khoá chính nó thì luôn được.
func TestEmergency_NotTheLastAdmin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, _, _, _, _ := emergencyWorld(t)

	// Chưa có quản trị thường: không có gì để giữ, khoá tài khoản khẩn cấp được.
	if _, err := w.store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Fatalf("khoá tài khoản khẩn cấp khi chưa có quản trị thường: %v", err)
	}
	if _, err := w.store.SetDisabled(ctx, "khan-cap", false); err != nil {
		t.Fatal(err)
	}
	create(t, w.store, "admin-1", auth.RoleAdmin)
	if _, err := w.store.SetDisabled(ctx, "admin-1", true); !errors.Is(err, auth.ErrLastAdmin) {
		t.Errorf("khoá quản trị thường cuối: %v, muốn ErrLastAdmin", err)
	}
	if _, err := w.store.SetRole(ctx, "admin-1", auth.RoleViewer); !errors.Is(err, auth.ErrLastAdmin) {
		t.Errorf("hạ quản trị thường cuối: %v, muốn ErrLastAdmin", err)
	}
	if _, err := w.store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Errorf("khoá tài khoản khẩn cấp: %v", err)
	}
}

// TestEmergency_Untried: tài khoản đang bật mà không ai vào từ trước mốc thì bị kể tên, tính từ lúc tạo nếu chưa vào
// lần nào; bị khoá thì không kể.
func TestEmergency_Untried(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w, _, _, kit, p := emergencyWorld(t)
	untried := func(before time.Time) []string {
		t.Helper()
		got, err := w.store.UntriedEmergencies(ctx, before)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if got := untried(time.Now().Add(-time.Hour)); len(got) != 0 {
		t.Errorf("vừa tạo mà đã bị kể: %q", got)
	}
	if got := untried(time.Now().Add(time.Hour)); !slices.Equal(got, []string{"khan-cap"}) {
		t.Errorf("chưa vào lần nào = %q, muốn khan-cap", got)
	}
	// Tạo từ lâu nhưng vừa vào thử: giờ vào thắng giờ tạo.
	if _, err := w.admin.Exec(ctx, "UPDATE siem.users SET created_at = now() - interval '200 days' WHERE login = 'khan-cap'"); err != nil {
		t.Fatal(err)
	}
	if got := untried(time.Now().Add(-90 * 24 * time.Hour)); !slices.Equal(got, []string{"khan-cap"}) {
		t.Errorf("tạo 200 ngày trước, chưa vào = %q", got)
	}
	if _, err := signInEmergency(t, w, kit, p.code(0)); err != nil {
		t.Fatal(err)
	}
	if got := untried(time.Now().Add(-90 * 24 * time.Hour)); len(got) != 0 {
		t.Errorf("vừa vào mà vẫn bị kể: %q", got)
	}
	if _, err := w.store.SetDisabled(ctx, "khan-cap", true); err != nil {
		t.Fatal(err)
	}
	if got := untried(time.Now().Add(time.Hour)); len(got) != 0 {
		t.Errorf("bị khoá mà vẫn bị kể: %q", got)
	}
}
