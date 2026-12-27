//go:build integration

package auth_test

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: auth.Authenticator trên PostgreSQL thật, đăng nhập bằng role siem_api như bản cài (LLD 07 mục 3.4). Người và
// vai trò được dựng bằng tài khoản quản trị, như siemctl.

// password là mật khẩu của người trong các bài này.
const password logging.Secret = "mot cau khac cung dai" //nolint:gosec // G101: mật khẩu bịa của bài thử

// world là một database đã migrate, có người truc-1 (analyst) và một Authenticator chạy bằng siem_api.
type world struct {
	store *auth.Store   // tài khoản quản trị
	admin *pgxpool.Pool // tài khoản quản trị, cho câu SQL chuẩn bị và kiểm
	api   *pgxpool.Pool // siem_api
	authn *auth.Authenticator
}

// newWorld dựng world.
func newWorld(t *testing.T) world {
	t.Helper()
	store, admin, dsn := newStore(t)
	hash, err := auth.HashPassword("truc-1", password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(t.Context(), "truc-1", auth.RoleAnalyst, hash); err != nil {
		t.Fatal(err)
	}
	api, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("pool siem_api: %v", err)
	}
	t.Cleanup(api.Close)
	return world{store: store, admin: admin, api: api, authn: auth.NewAuthenticator(api)}
}

// origin là nơi đến của các yêu cầu trong bài.
func origin() auth.Origin {
	return auth.Origin{ClientIP: netip.MustParseAddr("203.0.113.9"), RequestID: "req-1", UserAgent: "bai-thu"}
}

// login đăng nhập truc-1 và dừng bài nếu không được.
func (w world) login(t *testing.T) auth.Session {
	t.Helper()
	s, err := w.authn.Login(t.Context(), "truc-1", password, origin())
	if err != nil {
		t.Fatalf("đăng nhập: %v", err)
	}
	return s
}

// who trả người của token, dừng bài khi không hỏi được.
func (w world) who(t *testing.T, token logging.Secret) auth.Principal {
	t.Helper()
	p, err := w.authn.Session(t.Context(), token)
	if err != nil {
		t.Fatalf("Session: %v", err)
	}
	return p
}

// count trả kết quả của một câu đếm, chạy bằng tài khoản quản trị.
func (w world) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := w.admin.QueryRow(t.Context(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

// TestSession_LoginAndLogout: đăng nhập đúng cho phiên mang đúng người, quyền và phạm vi; mọi kiểu sai cùng một lỗi và
// không tạo phiên; đăng xuất thì phiên chết; đăng nhập và đăng xuất mỗi thứ một dòng kiểm toán.
func TestSession_LoginAndLogout(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)

	s := w.login(t)
	if raw, err := base64.RawURLEncoding.DecodeString(s.Token.Reveal()); err != nil || len(raw) != 32 {
		t.Errorf("token %d byte, %v; muốn 32 byte base64url", len(raw), err)
	}
	if d := time.Until(s.Expires); d < auth.SessionLife-time.Minute || d > auth.SessionLife+time.Minute {
		t.Errorf("hết hạn sau %v, muốn %v", d, auth.SessionLife)
	}
	p := w.who(t, s.Token)
	if p.Actor != "truc-1" || p.Role != auth.RoleAnalyst || !p.Allows(auth.AlertsTriage) || !p.Scope.All() {
		t.Errorf("người của phiên = %+v", p)
	}
	if again := w.login(t); again.Token == s.Token {
		t.Error("hai lần đăng nhập cùng một token")
	}
	if n := w.count(t, "SELECT count(*) FROM siem.sessions WHERE octet_length(token_sha256) = 32 AND user_agent = 'bai-thu' AND host(client_ip) = '203.0.113.9'"); n != 2 {
		t.Errorf("%d phiên có đủ dấu vết, muốn 2", n)
	}

	for name, tt := range map[string]struct {
		login    string
		password logging.Secret
	}{
		"sai mật khẩu":     {"truc-1", "mot cau khac khong dung"},
		"tên không có":     {"ke-la", password},
		"tên không hợp lệ": {"truc 1'; --", password},
		"mật khẩu rỗng":    {"truc-1", ""},
	} {
		if _, err := w.authn.Login(ctx, tt.login, tt.password, origin()); !errors.Is(err, auth.ErrDenied) {
			t.Errorf("%s: %v, muốn ErrDenied", name, err)
		}
		w.unlock(t)
	}
	if _, err := w.authn.Login(ctx, "  Truc-1 ", password, origin()); err != nil {
		t.Errorf("tên viết hoa và có khoảng trắng: %v", err)
	}

	if err := w.authn.Logout(ctx, s.Token, p, origin()); err != nil {
		t.Fatalf("đăng xuất: %v", err)
	}
	if got := w.who(t, s.Token); got.Known() {
		t.Errorf("sau khi đăng xuất vẫn là %q", got.Actor)
	}
	if err := w.authn.Logout(ctx, s.Token, p, origin()); err != nil {
		t.Errorf("đăng xuất lần hai: %v", err)
	}
	if got := w.who(t, "khong-phai-token"); got.Known() {
		t.Errorf("token bịa là %q", got.Actor)
	}

	rows, err := audit.List(ctx, w.admin, 100)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range rows {
		actions = append(actions, r.Action)
		if r.Actor != "truc-1" || r.Object != "truc-1" || r.ClientIP != "203.0.113.9" || r.RequestID != "req-1" {
			t.Errorf("dòng kiểm toán: %+v", r)
		}
	}
	if want := []string{"auth.login", "auth.login", "auth.login", "auth.logout"}; !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}
}

// unlock bỏ việc chờ của truc-1, để một bài thử nhiều lần sai không tự làm mình bị chậm.
func (w world) unlock(t *testing.T) {
	t.Helper()
	if _, err := w.store.Unlock(t.Context(), "truc-1"); err != nil {
		t.Fatal(err)
	}
}

// TestSession_Limits: hạn không dùng 60 phút, hạn tổng 12 giờ, và phiên thứ 21 đẩy phiên cũ nhất ra.
func TestSession_Limits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)

	s := w.login(t)
	set := func(sql string) {
		t.Helper()
		if _, err := w.admin.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	// Bỏ không 59 phút: còn dùng được, và giờ dùng gần nhất được ghi lại.
	set("UPDATE siem.sessions SET last_seen_at = now() - interval '59 minutes'")
	if !w.who(t, s.Token).Known() {
		t.Error("59 phút không dùng mà đã chết")
	}
	if n := w.count(t, "SELECT count(*) FROM siem.sessions WHERE last_seen_at > now() - interval '1 minute'"); n != 1 {
		t.Error("dùng phiên mà last_seen_at không được ghi lại")
	}
	// Mới ghi dưới một phút thì không ghi nữa.
	set("UPDATE siem.sessions SET last_seen_at = now() - interval '30 seconds'")
	w.who(t, s.Token)
	if n := w.count(t, "SELECT count(*) FROM siem.sessions WHERE last_seen_at < now() - interval '20 seconds'"); n != 1 {
		t.Error("ghi last_seen_at ở mỗi yêu cầu")
	}
	set("UPDATE siem.sessions SET last_seen_at = now() - interval '61 minutes'")
	if w.who(t, s.Token).Known() {
		t.Error("61 phút không dùng mà còn sống")
	}
	set("UPDATE siem.sessions SET last_seen_at = now(), expires_at = now() - interval '1 second'")
	if w.who(t, s.Token).Known() {
		t.Error("quá hạn tổng mà còn sống")
	}

	// Đăng nhập lần sau dọn phiên đã hết.
	first := w.login(t)
	if n := w.count(t, "SELECT count(*) FROM siem.sessions"); n != 1 {
		t.Errorf("%d phiên sau khi dọn, muốn 1", n)
	}
	for range auth.MaxSessions - 1 {
		w.login(t)
	}
	if n := w.count(t, "SELECT count(*) FROM siem.sessions"); n != auth.MaxSessions || !w.who(t, first.Token).Known() {
		t.Errorf("%d phiên, phiên đầu phải còn", n)
	}
	last := w.login(t)
	if n := w.count(t, "SELECT count(*) FROM siem.sessions"); n != auth.MaxSessions {
		t.Errorf("%d phiên sau phiên thứ %d, muốn %d", n, auth.MaxSessions+1, auth.MaxSessions)
	}
	if w.who(t, first.Token).Known() || !w.who(t, last.Token).Known() {
		t.Error("phiên cũ nhất phải bị đẩy ra, phiên mới phải dùng được")
	}
}

// TestSession_AccountChanges_INV09: khoá, đổi mật khẩu, đổi vai trò và đổi phạm vi có hiệu lực ở yêu cầu kế tiếp. Khoá
// và đổi mật khẩu còn xoá hẳn phiên, nên mở lại người bị khoá không làm phiên cũ sống lại.
func TestSession_AccountChanges_INV09(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	w := newWorld(t)
	create(t, w.store, "admin-1", auth.RoleAdmin)
	if _, err := w.admin.Exec(ctx, "INSERT INTO siem.sources (source_id, parser) VALUES ('bastion', 'sshd')"); err != nil {
		t.Fatal(err)
	}
	if err := w.store.CreateRole(ctx, "truc-may", auth.RoleAnalyst, []string{"bastion"}); err != nil {
		t.Fatal(err)
	}

	s := w.login(t)
	if _, err := w.store.SetRole(ctx, "truc-1", "truc-may"); err != nil {
		t.Fatal(err)
	}
	if p := w.who(t, s.Token); p.Role != "truc-may" || p.Scope.All() || !slices.Equal(p.Scope.Sources(), []string{"bastion"}) {
		t.Errorf("sau khi đổi vai trò: %+v", p)
	}
	if _, err := w.store.UpdateRole(ctx, "truc-may", auth.RoleChange{Like: auth.RoleViewer}); err != nil {
		t.Fatal(err)
	}
	if w.who(t, s.Token).Allows(auth.AlertsTriage) {
		t.Error("vai trò mất quyền mà phiên còn quyền")
	}

	if _, err := w.store.SetDisabled(ctx, "truc-1", true); err != nil {
		t.Fatal(err)
	}
	if w.who(t, s.Token).Known() {
		t.Error("người bị khoá còn vào được")
	}
	if _, err := w.store.SetDisabled(ctx, "truc-1", false); err != nil {
		t.Fatal(err)
	}
	if w.who(t, s.Token).Known() {
		t.Error("mở lại làm phiên cũ sống lại")
	}

	s = w.login(t)
	hash, err := auth.HashPassword("truc-1", password)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store.SetPassword(ctx, "truc-1", hash); err != nil {
		t.Fatal(err)
	}
	if w.who(t, s.Token).Known() || w.count(t, "SELECT count(*) FROM siem.sessions") != 0 {
		t.Error("đổi mật khẩu phải xoá mọi phiên")
	}
}

// TestLogin_HashChangedDuringLogin: mật khẩu bị đổi, hay người bị khoá, đúng giữa lúc đang đăng nhập thì không vào
// được: bước tạo phiên kiểm lại trong cùng giao dịch.
func TestLogin_HashChangedDuringLogin(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	for name, change := range map[string]func(world) error{
		"đổi mật khẩu": func(w world) error { return w.store.SetPassword(ctx, "truc-1", fakeHash) },
		"khoá":         func(w world) error { return second(w.store.SetDisabled(ctx, "truc-1", true)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.authn.SetAfterVerify(func() {
				if err := change(w); err != nil {
					t.Error(err)
				}
			})
			if _, err := w.authn.Login(ctx, "truc-1", password, origin()); !errors.Is(err, auth.ErrDenied) {
				t.Errorf("Login = %v, muốn ErrDenied", err)
			}
			if n := w.count(t, "SELECT (SELECT count(*) FROM siem.sessions) + (SELECT count(*) FROM siem.audit_log)"); n != 0 {
				t.Errorf("còn %d dòng phiên hay kiểm toán", n)
			}
		})
	}
}

// cheapHash là băm của secret với tham số nhỏ nhất, để bài về phép đếm không đo tốc độ Argon2id.
func cheapHash(secret string) auth.PasswordHash {
	salt := []byte("muoi-cua-bai-thu")
	key := argon2.IDKey([]byte(secret), salt, 1, 8, 1, 32)
	return auth.PasswordHash(fmt.Sprintf("$argon2id$v=19$m=8,t=1,p=1$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)))
}

// TestLogin_ParallelGuesses_T50: 100 lần sai cùng lúc vào một tài khoản chỉ có 5 lần được thử với băm thật: phép đếm
// đứng trước phép băm và PostgreSQL khoá dòng. Băm được làm rẻ để cả đợt xong trước khi hết một giây chờ đầu tiên.
func TestLogin_ParallelGuesses_T50(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if err := w.store.SetPassword(t.Context(), "truc-1", cheapHash(password.Reveal())); err != nil {
		t.Fatal(err)
	}
	w.authn.SetDummy(cheapHash("khong ai co mat khau nay"))
	w.authn.SetWait(time.Minute)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 100 {
		wg.Go(func() {
			<-start
			guess := logging.Secret(fmt.Sprintf("doan sai lan thu %d", i))
			if _, err := w.authn.Login(t.Context(), "truc-1", guess, origin()); !errors.Is(err, auth.ErrDenied) {
				t.Errorf("lần %d: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if n := w.count(t, "SELECT failed_logins FROM siem.users WHERE login = 'truc-1'"); n != 5 {
		t.Errorf("%d lần được thử, muốn 5", n)
	}
	// Đang phải chờ thì mật khẩu đúng cũng nhận cùng câu trả lời.
	if _, err := w.authn.Login(t.Context(), "truc-1", password, origin()); !errors.Is(err, auth.ErrDenied) {
		t.Errorf("đúng mật khẩu lúc đang phải chờ: %v", err)
	}
}

// peakHeap đo đỉnh byte heap đang dùng từ lúc gọi tới khi gọi hàm trả về, bằng cách lấy mẫu mỗi 2 ms.
func peakHeap() (stop func() uint64) {
	var (
		peak    uint64
		m       runtime.MemStats
		done    = make(chan struct{})
		stopped = make(chan struct{})
	)
	go func() {
		defer close(stopped)
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-done:
				return
			case <-tick.C:
			}
		}
	}()
	return func() uint64 {
		close(done)
		<-stopped
		return peak
	}
}

// TestLogin_HashFlood_T50: 200 đăng nhập cùng lúc chỉ băm 2 cái một lúc, nên heap tăng dưới 200 MiB (không giới hạn
// thì là 200 x 19 MiB), và phần chờ quá hạn nhận ErrBusy. Không t.Parallel: số đo là của cả tiến trình. Hạn chờ rút
// còn 1 giây để máy nhanh cũng có lần quá hạn.
func TestLogin_HashFlood_T50(t *testing.T) {
	w := newWorld(t)
	w.authn.SetWait(time.Second)

	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := peakHeap()
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		denied, busy int
	)
	start := make(chan struct{})
	for i := range 200 {
		wg.Go(func() {
			<-start
			_, err := w.authn.Login(t.Context(), fmt.Sprintf("ke-la-%d", i), password, origin())
			mu.Lock()
			defer mu.Unlock()
			switch {
			case errors.Is(err, auth.ErrDenied):
				denied++
			case errors.Is(err, auth.ErrBusy):
				busy++
			default:
				t.Errorf("lần %d: %v", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	grown := int64(stop()) - int64(before.HeapAlloc) //nolint:gosec // G115: heap không tới 2^63 byte
	t.Logf("denied %d, busy %d, đỉnh heap tăng %d MiB", denied, busy, grown>>20)
	if denied == 0 || busy == 0 {
		t.Errorf("denied %d, busy %d; muốn cả hai có", denied, busy)
	}
	if grown > 200<<20 {
		t.Errorf("heap tăng %d MiB, muốn dưới 200", grown>>20)
	}
}
