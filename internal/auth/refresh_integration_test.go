//go:build integration

package auth_test

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: như oidc_integration_test.go. Bài ở đây là việc hỏi lại nhà cung cấp về người đang có phiên và quy tắc khoá API
// của người đã nối (LLD 10 mục 3.7). "Đã 15 phút trôi qua" được giả bằng cách kéo oidc_refresh_at về quá khứ: giờ ở
// đây là giờ của PostgreSQL.

// reports gom kết quả các lần hỏi lại mà Authenticator báo.
type reports struct {
	mu  sync.Mutex
	got []auth.RefreshResult
}

// add là auth.RefreshReport.
func (r *reports) add(_ context.Context, result auth.RefreshResult, _ string, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, result)
}

// all trả các kết quả đã báo.
func (r *reports) all() []auth.RefreshResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.got)
}

// newReporting là newSSO với role_map chung và một reports nối vào.
func newReporting(t *testing.T) (sso, *reports) {
	t.Helper()
	s := newSSO(t, roles())
	seen := &reports{}
	folder := audit.NewFolder(audit.Writer(s.api), slog.New(slog.DiscardHandler))
	s.authn = auth.NewAuthenticator(s.api, folder, installKey(t), nil, auth.WithOIDC(s.provider, roles()),
		auth.OnRefresh(seen.add))
	return s, seen
}

// session đăng nhập bằng mã code và trả token của phiên.
func (s sso) session(t *testing.T, code logging.Secret) logging.Secret {
	t.Helper()
	in, err := s.signIn(t, code)
	if err != nil || in.Session.Token == "" {
		t.Fatalf("đăng nhập bằng %q: %+v, %v", code.Reveal(), in.Pending != "", err)
	}
	return in.Session.Token
}

// due làm cho mọi người có token tới lượt bị hỏi.
func (s sso) due(t *testing.T) {
	t.Helper()
	exec(t, s.admin, "UPDATE siem.users SET oidc_refresh_at = now() - interval '1 second' WHERE oidc_refresh_token IS NOT NULL")
}

// TestOIDC_RefreshRejectedClosesSession_INV09: nhà cung cấp từ chối thì mọi phiên của người đó chết ngay ở yêu cầu hỏi,
// token bị xoá, kiểm toán nói vì sao, và đường thụ động (Peek) cũng hỏi như đường thường.
func TestOIDC_RefreshRejectedClosesSession_INV09(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		ask  func(a *auth.Authenticator, ctx context.Context, token logging.Secret) (auth.Principal, error)
	}{
		{"yêu cầu của người", (*auth.Authenticator).Session},
		{"trang tự hỏi lại", (*auth.Authenticator).Peek},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, seen := newReporting(t)
			s.provider.person("ma", "sub-lan", "lan", "soc")
			laptop, phone := s.session(t, "ma"), s.session(t, "ma")
			s.provider.set(func(f *fakeProvider) { clear(f.tokens) }) // người này vừa bị khoá ở nhà cung cấp

			if p, err := s.authn.Session(t.Context(), laptop); err != nil || !p.Known() {
				t.Fatalf("chưa tới giờ hỏi mà phiên đã hỏng: %v", err)
			}
			if n := s.provider.refreshes(); n != 0 {
				t.Fatalf("hỏi %d lần trước giờ, muốn 0", n)
			}
			s.due(t)
			if p, err := tt.ask(s.authn, t.Context(), laptop); err != nil || p.Known() {
				t.Errorf("sau khi bị từ chối = %q, %v; muốn chưa đăng nhập", p.Actor, err)
			}
			if p := s.who(t, phone); p.Known() {
				t.Error("phiên thứ hai của người đó còn sống")
			}
			if n := s.count(t, "SELECT count(*) FROM siem.users WHERE login = 'lan' AND oidc_refresh_token IS NULL"); n != 1 {
				t.Error("token bị từ chối còn nằm trong bảng")
			}
			want := []string{`oidc auth.oidc lan denied {"reason":"refresh_rejected"}`}
			rows := s.rows(t, "auth.oidc")
			if diff := cmp.Diff(want, rows[len(rows)-1:]); diff != "" {
				t.Errorf("kiểm toán (-muốn +nhận):\n%s", diff)
			}
			if diff := cmp.Diff([]auth.RefreshResult{auth.RefreshRejected}, seen.all()); diff != "" {
				t.Errorf("báo (-muốn +nhận):\n%s", diff)
			}
			// Đăng nhập lại được thì vào lại: đây không phải khoá tài khoản.
			if p := s.who(t, s.session(t, "ma")); !p.Known() {
				t.Error("không đăng nhập lại được")
			}
		})
	}
}

// TestOIDC_RefreshFollowsGroups_INV09: nhóm đổi ở nhà cung cấp thì vai trò đổi ở lần hỏi kế, ngay trên phiên đang mở;
// không nhóm nào khớp nữa thì đóng; câu trả lời không có claim nhóm thì giữ vai trò.
func TestOIDC_RefreshFollowsGroups_INV09(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		groups []string // nil: không gửi claim
		role   string   // rỗng: phiên bị đóng
		audit  []string
	}{
		{"nhóm khác, vai khác", []string{"siem-admins"}, auth.RoleAdmin, []string{`oidc user.role lan ok {"from":"analyst","to":"admin"}`}},
		{"nhóm như cũ", []string{"soc"}, auth.RoleAnalyst, nil},
		{"không có claim nhóm", nil, auth.RoleAnalyst, nil},
		{"không còn nhóm nào khớp", []string{"ke-toan"}, "", []string{`oidc auth.oidc lan denied {"reason":"no_role_for_groups"}`}},
		{"claim nhóm rỗng", []string{}, "", []string{`oidc auth.oidc lan denied {"reason":"no_role_for_groups"}`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, _ := newReporting(t)
			s.provider.person("ma", "sub-lan", "lan", "soc")
			token := s.session(t, "ma")
			before := s.rows(t, "auth.oidc", "user.role")
			s.provider.person("ma", "sub-lan", "lan", tt.groups...)
			if tt.groups != nil && len(tt.groups) == 0 {
				s.provider.set(func(f *fakeProvider) {
					c := f.people["ma"]
					c.Groups, c.HasGroups = []string{}, true
					f.people["ma"] = c
				})
			}
			s.due(t)

			p := s.who(t, token)
			if p.Known() != (tt.role != "") || p.Known() && p.Role != tt.role {
				t.Errorf("người = %v vai %q, muốn vai %q", p.Known(), p.Role, tt.role)
			}
			got := s.rows(t, "auth.oidc", "user.role")[len(before):]
			if diff := cmp.Diff(tt.audit, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("kiểm toán (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestOIDC_ProviderDownKeepsSessions: không hỏi được không phải là bị từ chối. Phiên sống, token giữ (hay thay bằng bản
// đã xoay), và lượt kế cách một phút chứ không phải mỗi yêu cầu.
func TestOIDC_ProviderDownKeepsSessions(t *testing.T) {
	t.Parallel()
	for _, rotate := range []bool{false, true} {
		name := "không trả lời"
		if rotate {
			name = "trả token mới nhưng ID token không kiểm được"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, seen := newReporting(t)
			s.provider.person("ma", "sub-lan", "lan", "soc")
			token := s.session(t, "ma")
			s.provider.set(func(f *fakeProvider) { f.refreshErr, f.rotate = auth.ErrProviderUnreachable, rotate })
			s.due(t)

			for range 3 {
				if p := s.who(t, token); !p.Known() || p.Role != auth.RoleAnalyst {
					t.Fatal("nhà cung cấp hỏng mà mất phiên")
				}
			}
			if n := s.provider.refreshes(); n != 1 {
				t.Errorf("hỏi %d lần trong một phút, muốn 1", n)
			}
			if n := s.count(t, `SELECT count(*) FROM siem.users WHERE login = 'lan' AND oidc_refresh_token IS NOT NULL
				AND oidc_refresh_at BETWEEN now() + interval '30 seconds' AND now() + interval '1 minute'`); n != 1 {
				t.Error("lượt kế không được hẹn sau một phút")
			}
			if diff := cmp.Diff([]auth.RefreshResult{auth.RefreshUnavailable}, seen.all()); diff != "" {
				t.Errorf("báo (-muốn +nhận):\n%s", diff)
			}

			// Nhà cung cấp sống lại: lượt kế dùng đúng token đang hợp lệ.
			s.provider.set(func(f *fakeProvider) { f.refreshErr = nil })
			s.due(t)
			if p := s.who(t, token); !p.Known() {
				t.Error("nhà cung cấp sống lại mà phiên chết: token cất sai")
			}
			if got := seen.all(); got[len(got)-1] != auth.RefreshOK {
				t.Errorf("báo = %v", got)
			}
		})
	}
}

// TestOIDC_SlowProviderDoesNotFailRequest: nhà cung cấp trả lời chậm hơn hạn của yêu cầu thì yêu cầu vẫn thành công:
// việc đọc lại phiên và ghi giờ dùng có hạn riêng.
func TestOIDC_SlowProviderDoesNotFailRequest(t *testing.T) {
	t.Parallel()
	s, _ := newReporting(t)
	s.provider.person("ma", "sub-lan", "lan", "soc")
	token := s.session(t, "ma")
	exec(t, s.admin, "UPDATE siem.sessions SET last_seen_at = now() - interval '10 minutes'")
	s.due(t)
	const limit = 2 * time.Second
	s.provider.set(func(f *fakeProvider) { f.during = func() { time.Sleep(limit + 500*time.Millisecond) } })

	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	p, err := s.authn.Session(ctx, token)
	if err != nil || !p.Known() {
		t.Fatalf("yêu cầu hỏng vì nhà cung cấp chậm: %q, %v", p.Actor, err)
	}
	if n := s.count(t, "SELECT count(*) FROM siem.sessions WHERE last_seen_at > now() - interval '1 minute'"); n != 1 {
		t.Error("không ghi được giờ dùng gần nhất")
	}
}

// TestOIDC_NoRefreshTokenShortSession: không có refresh token thì không hỏi lại được, nên phiên chỉ sống một giờ.
func TestOIDC_NoRefreshTokenShortSession(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		offline bool
		life    time.Duration
	}{
		{"có refresh token", true, auth.SessionLife},
		{"không có", false, time.Hour},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, _ := newReporting(t)
			s.provider.set(func(f *fakeProvider) { f.offline = tt.offline })
			s.provider.person("ma", "sub-lan", "lan", "soc")
			in, err := s.signIn(t, "ma")
			if err != nil {
				t.Fatal(err)
			}
			if left := time.Until(in.Session.Expires); left > tt.life+time.Minute || left < tt.life-time.Minute {
				t.Errorf("phiên còn %v, muốn %v", left, tt.life)
			}
		})
	}
}

// TestOIDC_SecondDeviceKeepsFirst: token là của người, không phải của phiên. Với nhà cung cấp huỷ token cũ khi đăng
// nhập lần nữa (Dex), lần hỏi kế dùng token mới nhất nên máy thứ nhất không bị đá.
func TestOIDC_SecondDeviceKeepsFirst(t *testing.T) {
	t.Parallel()
	s, _ := newReporting(t)
	s.provider.set(func(f *fakeProvider) { f.oneSession = true })
	s.provider.person("ma", "sub-lan", "lan", "soc")
	laptop, phone := s.session(t, "ma"), s.session(t, "ma")
	for range 2 {
		s.due(t)
		if !s.who(t, laptop).Known() || !s.who(t, phone).Known() {
			t.Fatal("đăng nhập máy thứ hai làm máy thứ nhất bị đá ra")
		}
	}
	if n := s.provider.refreshes(); n != 2 {
		t.Errorf("hỏi %d lần, muốn 2", n)
	}
}

// TestOIDC_ConcurrentRefreshKeepsSession: nhiều yêu cầu cùng thấy tới giờ thì đúng một cái gọi nhà cung cấp. Gọi hai
// lần với cùng token là tự làm mình bị từ chối, vì token xoay.
func TestOIDC_ConcurrentRefreshKeepsSession(t *testing.T) {
	t.Parallel()
	s, _ := newReporting(t)
	s.provider.person("ma", "sub-lan", "lan", "soc")
	token := s.session(t, "ma")
	id := s.who(t, token).UserID
	// Nhà cung cấp chậm: các yêu cầu khác giành lượt trong lúc yêu cầu đầu còn đang chờ.
	s.provider.set(func(f *fakeProvider) { f.during = func() { time.Sleep(200 * time.Millisecond) } })
	s.due(t)

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			<-start
			if err := s.authn.Recheck(t.Context(), id); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()

	if n := s.provider.refreshes(); n != 1 {
		t.Errorf("hỏi %d lần, muốn 1", n)
	}
	if !s.who(t, token).Known() {
		t.Error("phiên bị đóng bởi chính việc hỏi lại")
	}
}

// TestOIDC_SignInDuringRefreshWins: người đó đăng nhập lại trong lúc đang hỏi bằng token cũ. Token mới thắng: kết quả
// cũ, kể cả "từ chối", bị bỏ.
func TestOIDC_SignInDuringRefreshWins(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		err  error
	}{
		{"cũ bị từ chối", auth.ErrRefreshRejected},
		{"cũ không trả lời", auth.ErrProviderUnreachable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s, seen := newReporting(t)
			s.provider.person("ma", "sub-lan", "lan", "soc")
			old := s.session(t, "ma")
			var fresh logging.Secret
			s.provider.set(func(f *fakeProvider) {
				f.refreshErr = tt.err
				f.during = func() { fresh = s.session(t, "ma") }
			})
			s.due(t)

			if err := s.authn.Recheck(t.Context(), s.id(t, "lan")); err != nil {
				t.Fatal(err)
			}
			s.provider.set(func(f *fakeProvider) { f.refreshErr, f.during = nil, nil })
			if !s.who(t, old).Known() || !s.who(t, fresh).Known() {
				t.Fatal("kết quả của token cũ đóng phiên")
			}
			if n := s.count(t, `SELECT count(*) FROM siem.users WHERE login = 'lan'
				AND oidc_refresh_at > now() + interval '14 minutes'`); n != 1 {
				t.Error("giờ hẹn của lần đăng nhập mới bị ghi đè")
			}
			if got := seen.all(); slices.Contains(got, auth.RefreshRejected) {
				t.Errorf("báo = %v", got)
			}
			s.due(t)
			if !s.who(t, fresh).Known() {
				t.Error("token mới đã bị mất")
			}
		})
	}
}

// id trả mã của người login.
func (s sso) id(t *testing.T, login string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := s.admin.QueryRow(t.Context(), "SELECT user_id FROM siem.users WHERE login = $1", login).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestOIDC_SubjectChangeClosesSessions: token của người này mà ra danh tính khác thì không tin nữa.
func TestOIDC_SubjectChangeClosesSessions(t *testing.T) {
	t.Parallel()
	s, _ := newReporting(t)
	s.provider.person("ma", "sub-lan", "lan", "soc")
	token := s.session(t, "ma")
	s.provider.person("ma", "sub-khac", "lan", "soc")
	s.due(t)
	if s.who(t, token).Known() {
		t.Error("phiên còn sống dù danh tính đổi")
	}
	rows := s.rows(t, "auth.oidc")
	if got := rows[len(rows)-1]; got != `oidc auth.oidc lan denied {"reason":"subject_changed"}` {
		t.Errorf("kiểm toán = %s", got)
	}
}

// TestOIDC_PendingStepCarriesToken: người còn phải nhập mã của siem-go thì refresh token đi cùng bước chờ, và chỉ thành
// token của người đó khi mã đúng.
func TestOIDC_PendingStepCarriesToken(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newReporting(t)
	c := s.clocked()
	s.provider.person("ma", "sub-lan", "lan", "soc")
	p, _ := s.enrolWithoutPassword(t, c, s.session(t, "ma"))

	in, err := s.signIn(t, "ma")
	if err != nil || in.Pending == "" {
		t.Fatalf("muốn chờ mã: %v", err)
	}
	var latest logging.Secret
	s.provider.set(func(f *fakeProvider) { latest = logging.Secret(fmt.Sprintf("rt-%d", f.issued)) })
	done, err := s.authn.CompleteLogin(ctx, in.Pending, p.next(), origin())
	if err != nil {
		t.Fatalf("CompleteLogin: %v", err)
	}
	s.due(t)
	if !s.who(t, done.Session.Token).Known() {
		t.Fatal("phiên sau bước mã bị đóng ở lần hỏi")
	}
	s.provider.set(func(f *fakeProvider) {
		if diff := cmp.Diff([]logging.Secret{latest}, f.refreshed); diff != "" {
			t.Errorf("token đem hỏi (-muốn +nhận):\n%s", diff)
		}
	})
}

// TestAPIKey_OwnerNotSeen30Days_INV09: khoá của người đã nối ngừng khi hơn 30 ngày không thấy người đó, cả ở cửa khoá
// lẫn ở việc nền chạy thay khoá, và chạy lại khi họ đăng nhập. Người chưa nối không bị quy tắc này.
func TestAPIKey_OwnerNotSeen30Days_INV09(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newReporting(t)
	c := &clock{now: time.Now()}
	s.authn.SetNow(c.Now)
	s.provider.person("ma", "sub-lan", "lan", "soc")
	s.session(t, "ma")
	create(t, s.store, "mat-khau", auth.RoleAnalyst)
	const life = 90 * 24 * time.Hour
	linked, _, err := s.store.CreateKey(ctx, "lan", "bot", []auth.Permission{auth.AlertsRead}, life)
	if err != nil {
		t.Fatal(err)
	}
	local, _, err := s.store.CreateKey(ctx, "mat-khau", "bot", []auth.Permission{auth.AlertsRead}, life)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := s.store.Keys(ctx, "lan")
	if err != nil || len(keys) != 1 {
		t.Fatalf("Keys: %v %v", keys, err)
	}
	id := s.id(t, "lan")
	// works hỏi cả hai cửa; chúng phải luôn đồng ý.
	works := func() bool {
		t.Helper()
		p, err := s.authn.Key(ctx, linked)
		if err != nil {
			t.Fatal(err)
		}
		cur, err := s.authn.Current(ctx, id, keys[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		if p.Known() != cur.Known() {
			t.Errorf("cửa khoá = %v mà việc nền = %v", p.Known(), cur.Known())
		}
		return p.Known()
	}

	c.Advance(29 * 24 * time.Hour)
	if !works() {
		t.Fatal("khoá ngừng khi người đó mới vắng 29 ngày")
	}
	if idle, err := s.store.IdleKeyOwners(ctx, c.Now().Add(-(auth.KeyIdleLimit - auth.KeyIdleWarning))); err != nil ||
		len(idle) != 1 || idle[0].Login != "lan" {
		t.Errorf("người cần nhắc = %+v, %v; muốn riêng lan", idle, err)
	}
	c.Advance(2 * 24 * time.Hour)
	if works() {
		t.Fatal("khoá còn chạy khi người đó đã vắng 31 ngày")
	}
	if p, err := s.authn.Key(ctx, local); err != nil || !p.Known() {
		t.Errorf("khoá của người chưa nối cũng ngừng: %v", err)
	}
	if p, err := s.authn.Current(ctx, id, [16]byte{}); err != nil || !p.Known() {
		t.Errorf("việc của chính người đó (không qua khoá) bị chặn: %v", err)
	}

	// Họ quay lại: giờ vào cuối là bây giờ.
	exec(t, s.admin, "UPDATE siem.users SET last_login_at = now() - interval '31 days' WHERE login = 'lan'")
	s.authn.SetNow(time.Now)
	if works() {
		t.Fatal("giờ vào cuối 31 ngày trước mà khoá còn chạy")
	}
	s.session(t, "ma")
	if !works() {
		t.Error("đăng nhập lại mà khoá không chạy lại")
	}
}

// TestStore_UnlinkedKeys: trang sức khoẻ kể khoá còn sống của người chưa nối, và chỉ những khoá đó.
func TestStore_UnlinkedKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newReporting(t)
	s.provider.person("ma", "sub-lan", "lan", "soc")
	s.session(t, "ma")
	create(t, s.store, "mat-khau", auth.RoleAnalyst)
	for _, owner := range []string{"lan", "mat-khau"} {
		if _, _, err := s.store.CreateKey(ctx, owner, "bot", []auth.Permission{auth.AlertsRead}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.store.UnlinkedKeys(ctx)
	if err != nil || len(got) != 1 || got[0].Owner != "mat-khau" || got[0].Name != "bot" {
		t.Errorf("khoá của người chưa nối = %+v, %v", got, err)
	}
	if _, err := s.store.SetDisabled(ctx, "mat-khau", true); err != nil {
		t.Fatal(err)
	}
	if got, err := s.store.UnlinkedKeys(ctx); err != nil || len(got) != 0 {
		t.Errorf("người đã khoá vẫn bị kể: %+v, %v", got, err)
	}
}
