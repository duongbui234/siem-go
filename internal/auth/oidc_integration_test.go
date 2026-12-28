//go:build integration

package auth_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Seam: auth.Authenticator với nhà cung cấp giả, trên PostgreSQL thật bằng role siem_api (LLD 10 mục 3.5, 3.6). Chữ ký
// và HTTP nằm ở internal/auth/oidcclient; đường đủ với Dex nằm ở internal/e2e.

// issuer là địa chỉ của nhà cung cấp giả.
const issuer = "https://id.lab.example"

// fakeProvider là auth.Provider giả: Exchange trả claim bài đặt cho mã đó. Refresh token của nó xoay mỗi lần dùng,
// như nhà cung cấp thật bật rotation: dùng lại token cũ là bị từ chối.
type fakeProvider struct {
	mu       sync.Mutex
	people   map[string]auth.ProviderClaims // mã đăng nhập → claim
	startErr error
	codeErr  error
	sent     map[string][2]string // state → nonce, verifier mà AuthURL nhận
	calls    int                  // số lần Exchange

	offline    bool                      // Exchange và Refresh có cấp refresh token
	oneSession bool                      // lần đăng nhập mới huỷ token cũ của người đó, như Dex
	tokens     map[logging.Secret]string // token còn sống → mã của người
	issued     int
	refreshErr error            // Refresh trả lỗi này, sau khi đã xoay token nếu rotate
	rotate     bool             // khi có refreshErr: vẫn trả token mới, như lúc ID token không kiểm được
	refreshed  []logging.Secret // các token Refresh nhận, theo thứ tự
	during     func()           // chạy trong lúc Refresh, ngoài khoá
}

// AuthURL cài auth.Provider: chép state vào địa chỉ để bài đọc ra, và nhớ nonce, verifier của nó.
func (f *fakeProvider) AuthURL(_ context.Context, state, nonce, verifier string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return "", f.startErr
	}
	f.sent[state] = [2]string{nonce, verifier}
	return issuer + "/auth?" + url.Values{"state": {state}}.Encode(), nil
}

// Exchange cài auth.Provider. Đòi đúng cặp nonce, verifier của một lượt đã bắt đầu, như nhà cung cấp thật đòi.
func (f *fakeProvider) Exchange(_ context.Context, code logging.Secret, nonce, verifier string) (auth.ProviderClaims, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.codeErr != nil {
		return auth.ProviderClaims{}, f.codeErr
	}
	for _, s := range f.sent {
		if s == [2]string{nonce, verifier} {
			claims, ok := f.people[code.Reveal()]
			if !ok {
				return auth.ProviderClaims{}, auth.ErrProviderRefused
			}
			if f.offline {
				if f.oneSession {
					maps.DeleteFunc(f.tokens, func(_ logging.Secret, c string) bool { return c == code.Reveal() })
				}
				claims.RefreshToken = f.issue(code.Reveal())
			}
			return claims, nil
		}
	}
	return auth.ProviderClaims{}, errors.New("nonce and verifier belong to no sign-in")
}

// issue cấp một refresh token mới cho người của mã code. Người gọi giữ f.mu.
func (f *fakeProvider) issue(code string) logging.Secret {
	f.issued++
	token := logging.Secret(fmt.Sprintf("rt-%d", f.issued))
	f.tokens[token] = code
	return token
}

// Refresh cài auth.Provider: đổi một token còn sống lấy claim hiện tại của người đó cùng token mới.
func (f *fakeProvider) Refresh(_ context.Context, token logging.Secret) (auth.ProviderClaims, error) {
	f.mu.Lock()
	during := f.during
	f.refreshed = append(f.refreshed, token)
	f.mu.Unlock()
	if during != nil {
		during()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	code, ok := f.tokens[token]
	if f.refreshErr != nil {
		var out auth.ProviderClaims
		if f.rotate && ok {
			delete(f.tokens, token)
			out.RefreshToken = f.issue(code)
		}
		return out, f.refreshErr
	}
	if !ok {
		return auth.ProviderClaims{}, auth.ErrRefreshRejected
	}
	delete(f.tokens, token)
	claims := f.people[code]
	if f.offline {
		claims.RefreshToken = f.issue(code)
	}
	return claims, nil
}

// set chạy change khi giữ f.mu: đổi nhà cung cấp giữa chừng một bài.
func (f *fakeProvider) set(change func(*fakeProvider)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

// refreshes trả số lần Refresh được gọi.
func (f *fakeProvider) refreshes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.refreshed)
}

// person đặt claim cho mã code: sub, tên, email theo tên, và các nhóm.
func (f *fakeProvider) person(code, subject, username string, groups ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.people[code] = auth.ProviderClaims{
		Issuer: issuer, Subject: subject, Username: username, Email: username + "@lab.example",
		Groups: groups, HasGroups: groups != nil,
	}
}

// roles là role_map của các bài: dòng trên thắng.
func roles() []auth.RoleRule {
	return []auth.RoleRule{{Group: "siem-admins", Role: auth.RoleAdmin}, {Group: "soc", Role: auth.RoleAnalyst}, {Group: "xem", Role: auth.RoleViewer}}
}

// sso là một world có OIDC bật trên nhà cung cấp giả.
type sso struct {
	world
	provider *fakeProvider
}

// newSSO dựng sso với role_map rules.
func newSSO(t *testing.T, rules []auth.RoleRule) sso {
	t.Helper()
	w := newWorld(t)
	p := &fakeProvider{
		people: map[string]auth.ProviderClaims{}, sent: map[string][2]string{}, tokens: map[logging.Secret]string{}, offline: true,
	}
	folder := audit.NewFolder(audit.Writer(w.api), slog.New(slog.DiscardHandler))
	w.authn = auth.NewAuthenticator(w.api, folder, installKey(t), nil, auth.WithOIDC(p, rules))
	return sso{world: w, provider: p}
}

// start bắt đầu một lượt và trả state cùng bí mật trình duyệt.
func (s sso) start(t *testing.T, next string, from auth.Origin) (logging.Secret, logging.Secret) {
	t.Helper()
	started, err := s.authn.StartOIDC(t.Context(), next, from)
	if err != nil {
		t.Fatalf("StartOIDC: %v", err)
	}
	u, err := url.Parse(started.URL)
	if err != nil {
		t.Fatal(err)
	}
	return logging.Secret(u.Query().Get("state")), started.Browser
}

// signIn đi trọn một lượt với mã code.
func (s sso) signIn(t *testing.T, code logging.Secret) (auth.OIDCLogin, error) {
	t.Helper()
	state, browser := s.start(t, "/rules", origin())
	return s.authn.FinishOIDC(t.Context(), auth.OIDCCallback{State: state, Code: code, Browser: browser}, origin())
}

// mustSignIn là signIn phải thành công; trả người của phiên.
func (s sso) mustSignIn(t *testing.T, code logging.Secret) auth.Principal {
	t.Helper()
	in, err := s.signIn(t, code)
	if err != nil {
		t.Fatalf("đăng nhập bằng %q: %v", code.Reveal(), err)
	}
	p := s.who(t, in.Session.Token)
	if !p.Known() {
		t.Fatalf("phiên vừa tạo cho %q không dùng được", code.Reveal())
	}
	return p
}

// rows trả các dòng kiểm toán theo thứ tự ghi, dạng "actor action object result detail".
func (s sso) rows(t *testing.T, actions ...string) []string {
	t.Helper()
	rows, err := s.admin.Query(t.Context(), `SELECT concat_ws(' ', actor, action, object, result, detail::text)
		FROM siem.audit_log WHERE action = ANY($1) ORDER BY seq`, actions)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestOIDC_NewPersonFromRoleMap: người chưa gặp có nhóm khớp được tạo không mật khẩu, vai trò của dòng đầu khớp, cùng
// hai dòng kiểm toán; lần sau là đúng người đó, và phiên quay về đúng đường.
func TestOIDC_NewPersonFromRoleMap(t *testing.T) {
	t.Parallel()
	s := newSSO(t, roles())
	s.provider.person("ma-lan", "sub-lan", "Lan@lab.example", "xem", "soc")

	in, err := s.signIn(t, "ma-lan")
	if err != nil {
		t.Fatal(err)
	}
	p := s.who(t, in.Session.Token)
	if p.Actor != "lan" || p.Role != auth.RoleAnalyst || in.Next != "/rules" || in.Pending != "" {
		t.Errorf("người = %q vai %q, next %q; muốn lan, analyst (dòng soc đứng trước xem), /rules", p.Actor, p.Role, in.Next)
	}
	again := s.mustSignIn(t, "ma-lan")
	if again.UserID != p.UserID {
		t.Error("lần sau ra một người khác")
	}
	if n := s.count(t, `SELECT count(*) FROM siem.users WHERE login = 'lan' AND password_hash IS NULL
		AND oidc_issuer = $1 AND oidc_subject = 'sub-lan' AND last_login_at IS NOT NULL`, issuer); n != 1 {
		t.Error("người mới không đúng dạng: phải không mật khẩu, mang (iss, sub), có giờ vào")
	}
	want := []string{
		`oidc user.create lan ok {"role":"analyst","subject":"sub-lan"}`,
		`lan auth.oidc lan ok {}`,
		`lan auth.oidc lan ok {}`,
	}
	if diff := cmp.Diff(want, s.rows(t, "user.create", "auth.oidc")); diff != "" {
		t.Errorf("kiểm toán (-muốn +nhận):\n%s", diff)
	}
}

// TestOIDC_SameEmailOtherSubject: người được nhận theo (iss, sub), không theo email hay tên. Subject khác cùng email
// không bao giờ vào tài khoản cũ.
func TestOIDC_SameEmailOtherSubject(t *testing.T) {
	t.Parallel()
	s := newSSO(t, roles())
	s.provider.person("ma-cu", "sub-cu", "lan", "soc")
	old := s.mustSignIn(t, "ma-cu")

	// Cùng tên, cùng email, sub khác: tên đã có người, nên từ chối chứ không nối.
	s.provider.person("ma-moi", "sub-moi", "lan", "soc")
	if _, err := s.signIn(t, "ma-moi"); !errors.Is(err, auth.ErrNoAccess) {
		t.Fatalf("trùng tên: %v, muốn ErrNoAccess", err)
	}
	// Cùng email, tên khác: một người khác hẳn.
	s.provider.mu.Lock()
	s.provider.people["ma-khac"] = auth.ProviderClaims{
		Issuer: issuer, Subject: "sub-khac", Username: "lan2", Email: "lan@lab.example", Groups: []string{"soc"}, HasGroups: true,
	}
	s.provider.mu.Unlock()
	if other := s.mustSignIn(t, "ma-khac"); other.UserID == old.UserID {
		t.Error("cùng email mà ra cùng một người")
	}
	// Đổi email và tên ở nhà cung cấp, giữ sub: vẫn là người cũ, tên trong siem-go không đổi.
	s.provider.person("ma-doi-ten", "sub-cu", "lan-moi", "soc")
	if renamed := s.mustSignIn(t, "ma-doi-ten"); renamed.UserID != old.UserID || renamed.Actor != "lan" {
		t.Errorf("cùng sub mà ra %q", renamed.Actor)
	}
	want := `unknown auth.oidc unknown denied {"reason":"name_taken","subject":"sub-moi","username":"lan"}`
	if got := s.rows(t, "auth.oidc"); !slices.Contains(got, want) {
		t.Errorf("thiếu dòng từ chối có subject:\n%s", strings.Join(got, "\n"))
	}
}

// TestOIDC_MissingGroupsRefused: role_map khai mà token thiếu claim nhóm, hay không nhóm nào khớp, thì từ chối, kể cả
// người đã có; không tạo người, không tạo phiên, không đổi vai trò, và lý do nằm ở kiểm toán.
func TestOIDC_MissingGroupsRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		groups []string
		reason string
	}{
		"không có claim nhóm": {nil, "groups_claim_missing"},
		"không nhóm nào":      {[]string{}, "no_role_for_groups"},
		"nhóm không khớp":     {[]string{"ke-toan", "SOC"}, "no_role_for_groups"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSSO(t, roles())
			s.provider.person("ma-cu", "sub-cu", "lan", "soc")
			s.mustSignIn(t, "ma-cu")
			s.provider.person("ma-cu", "sub-cu", "lan", tt.groups...)
			s.provider.person("ma-moi", "sub-moi", "binh", tt.groups...)
			for _, code := range []logging.Secret{"ma-cu", "ma-moi"} {
				if _, err := s.signIn(t, code); !errors.Is(err, auth.ErrNoAccess) {
					t.Errorf("%s: %v, muốn ErrNoAccess", code.Reveal(), err)
				}
			}
			if n := s.count(t, "SELECT count(*) FROM siem.users WHERE login = 'binh'"); n != 0 {
				t.Error("người bị từ chối vẫn được tạo")
			}
			if n := s.count(t, "SELECT count(*) FROM siem.sessions"); n != 1 {
				t.Errorf("%d phiên, muốn chỉ phiên trước đó", n)
			}
			if n := s.count(t, "SELECT count(*) FROM siem.users WHERE login = 'lan' AND role_id = 'analyst'"); n != 1 {
				t.Error("từ chối mà vẫn đổi vai trò")
			}
			if n := s.count(t, `SELECT count(*) FROM siem.audit_log WHERE action = 'auth.oidc' AND result = 'denied'
				AND detail::jsonb->>'reason' = $1`, tt.reason); n != 2 {
				t.Errorf("%d dòng từ chối mang lý do %s, muốn 2 (mỗi người một dòng)", n, tt.reason)
			}
		})
	}
}

// TestOIDC_RoleFollowsGroups_INV09: nhóm đổi ở nhà cung cấp thì vai trò đổi ở lần đăng nhập sau, có kiểm toán, và phiên
// đang mở thấy vai trò mới ngay.
func TestOIDC_RoleFollowsGroups_INV09(t *testing.T) {
	t.Parallel()
	s := newSSO(t, roles())
	s.provider.person("ma", "sub-lan", "lan", "soc")
	first, err := s.signIn(t, "ma")
	if err != nil {
		t.Fatal(err)
	}
	s.provider.person("ma", "sub-lan", "lan", "xem")
	s.mustSignIn(t, "ma")
	if p := s.who(t, first.Session.Token); p.Role != auth.RoleViewer {
		t.Errorf("phiên cũ còn vai %q, muốn viewer", p.Role)
	}
	want := []string{`oidc user.role lan ok {"from":"analyst","to":"viewer"}`}
	if diff := cmp.Diff(want, s.rows(t, "user.role")); diff != "" {
		t.Errorf("kiểm toán (-muốn +nhận):\n%s", diff)
	}
}

// TestOIDC_EmptyRoleMapNeedsLink: role_map trống thì người lạ bị từ chối (kiểm toán có subject để quản trị nối), còn
// người đã nối giữ vai trò đặt tay dù nhà cung cấp nói gì.
func TestOIDC_EmptyRoleMapNeedsLink(t *testing.T) {
	t.Parallel()
	s := newSSO(t, nil)
	s.provider.person("ma", "sub-truc", "truc-1", "siem-admins")
	if _, err := s.signIn(t, "ma"); !errors.Is(err, auth.ErrNoAccess) {
		t.Fatalf("chưa nối: %v, muốn ErrNoAccess", err)
	}
	want := `unknown auth.oidc unknown denied {"reason":"unknown_identity","subject":"sub-truc","username":"truc-1"}`
	if got := s.rows(t, "auth.oidc"); !slices.Contains(got, want) {
		t.Errorf("thiếu dòng từ chối:\n%s", strings.Join(got, "\n"))
	}
	exec(t, s.admin, "UPDATE siem.users SET oidc_issuer = $1, oidc_subject = 'sub-truc' WHERE login = 'truc-1'", issuer)
	if p := s.mustSignIn(t, "ma"); p.Actor != "truc-1" || p.Role != auth.RoleAnalyst {
		t.Errorf("người = %q vai %q, muốn truc-1 giữ analyst", p.Actor, p.Role)
	}
}

// TestOIDC_Refusals: người bị khoá, tên không đặt được và vai trò viết sai trong role_map đều là từ chối có lý do.
func TestOIDC_Refusals(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		rules    []auth.RoleRule
		username string
		prepare  string
		reason   string
	}{
		"đang khoá":             {roles(), "truc-1", "UPDATE siem.users SET oidc_issuer = '" + issuer + "', oidc_subject = 'sub', disabled_at = now() WHERE login = 'truc-1'", "disabled"},
		"tên có dấu cách":       {roles(), "Nguyễn Văn A", "", "name_not_usable"},
		"tên dành riêng":        {roles(), "unknown", "", "name_not_usable"},
		"vai trò không có":      {[]auth.RoleRule{{Group: "soc", Role: "khong-co"}}, "lan", "", "unknown_role_in_role_map"},
		"đổi sang vai không có": {[]auth.RoleRule{{Group: "soc", Role: "khong-co"}}, "truc-1", "UPDATE siem.users SET oidc_issuer = '" + issuer + "', oidc_subject = 'sub' WHERE login = 'truc-1'", "unknown_role_in_role_map"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newSSO(t, tt.rules)
			if tt.prepare != "" {
				exec(t, s.admin, tt.prepare)
			}
			s.provider.person("ma", "sub", tt.username, "soc")
			if _, err := s.signIn(t, "ma"); !errors.Is(err, auth.ErrNoAccess) {
				t.Fatalf("err = %v, muốn ErrNoAccess", err)
			}
			if n := s.count(t, "SELECT count(*) FROM siem.sessions"); n != 0 {
				t.Error("từ chối mà vẫn có phiên")
			}
			if n := s.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'auth.oidc' AND detail::jsonb->>'reason' = $1", tt.reason); n != 1 {
				t.Errorf("thiếu dòng từ chối %s:\n%s", tt.reason, strings.Join(s.rows(t, "auth.oidc"), "\n"))
			}
		})
	}
}

// TestOIDC_FlowSingleUseAndBrowserBound: state dùng được một lần và chỉ ở trình duyệt đã bắt đầu; hết hạn thì thôi.
// Lượt quay về mang cookie khác tiêu luôn lượt. Bảng chỉ giữ băm.
func TestOIDC_FlowSingleUseAndBrowserBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	s.provider.person("ma", "sub-lan", "lan", "soc")
	finish := func(state, browser logging.Secret) error {
		_, err := s.authn.FinishOIDC(ctx, auth.OIDCCallback{State: state, Code: "ma", Browser: browser}, origin())
		return err
	}

	state, browser := s.start(t, "", origin())
	if n := s.count(t, `SELECT count(*) FROM siem.oidc_flows WHERE state_sha256 = sha256(convert_to($1, 'UTF8'))
		AND browser_sha256 = sha256(convert_to($2, 'UTF8'))`, state.Reveal(), browser.Reveal()); n != 1 {
		t.Fatal("lượt không được cất theo băm")
	}
	if err := finish(state, browser); err != nil {
		t.Fatalf("lần đầu: %v", err)
	}
	if err := finish(state, browser); !errors.Is(err, auth.ErrNoFlow) {
		t.Errorf("dùng lại: %v, muốn ErrNoFlow", err)
	}

	state, browser = s.start(t, "", origin())
	_, otherBrowser := s.start(t, "", origin())
	calls := s.provider.calls
	for name, b := range map[string]logging.Secret{"cookie của lượt khác": otherBrowser, "không cookie": ""} {
		if err := finish(state, b); !errors.Is(err, auth.ErrNoFlow) {
			t.Errorf("%s: %v, muốn ErrNoFlow", name, err)
		}
	}
	if err := finish(state, browser); !errors.Is(err, auth.ErrNoFlow) {
		t.Errorf("sau khi bị thử sai, lượt còn dùng được: %v", err)
	}

	state, browser = s.start(t, "", origin())
	exec(t, s.admin, "UPDATE siem.oidc_flows SET expires_at = now() - interval '1 second'")
	if err := finish(state, browser); !errors.Is(err, auth.ErrNoFlow) {
		t.Errorf("hết hạn: %v, muốn ErrNoFlow", err)
	}

	state, browser = s.start(t, "", origin())
	_, err := s.authn.FinishOIDC(ctx, auth.OIDCCallback{State: state, Error: "access_denied", Browser: browser}, origin())
	if !errors.Is(err, auth.ErrProviderRefused) {
		t.Errorf("nhà cung cấp báo lỗi: %v, muốn ErrProviderRefused", err)
	}
	if s.provider.calls != calls {
		t.Errorf("đổi mã %d lần cho những lượt bị từ chối, muốn 0", s.provider.calls-calls)
	}
}

// TestOIDC_ProviderErrors: lỗi của nhà cung cấp đi ra đúng loại, có dòng kiểm toán, không tạo phiên; không tới được lúc
// bắt đầu thì không ghi lượt nào.
func TestOIDC_ProviderErrors(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]error{
		"provider_unreachable": auth.ErrProviderUnreachable,
		"token_refused":        auth.ErrProviderRefused,
		"token_time":           auth.ErrTokenTime,
	} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			s := newSSO(t, roles())
			s.provider.codeErr = fmt.Errorf("%w: chi tiết", want)
			if _, err := s.signIn(t, "ma"); !errors.Is(err, want) {
				t.Fatalf("err = %v, muốn %v", err, want)
			}
			if n := s.count(t, "SELECT count(*) FROM siem.audit_log WHERE action = 'auth.oidc' AND detail::jsonb->>'reason' = $1", reason); n != 1 {
				t.Errorf("thiếu dòng kiểm toán %s", reason)
			}
			if n := s.count(t, "SELECT (SELECT count(*) FROM siem.sessions) + (SELECT count(*) FROM siem.oidc_flows)"); n != 0 {
				t.Errorf("còn %d dòng phiên hay lượt", n)
			}
		})
	}

	s := newSSO(t, roles())
	s.provider.startErr = auth.ErrProviderUnreachable
	if _, err := s.authn.StartOIDC(t.Context(), "", origin()); !errors.Is(err, auth.ErrProviderUnreachable) {
		t.Errorf("err = %v", err)
	}
	if n := s.count(t, "SELECT count(*) FROM siem.oidc_flows"); n != 0 {
		t.Error("nhà cung cấp chết mà vẫn ghi lượt")
	}
}

// TestOIDC_StartLimits: một địa chỉ đúng 20 lượt trong cửa sổ; bảng đầy thì không ai bắt đầu được cho tới khi lượt cũ
// hết hạn, và lượt hết hạn được dọn.
func TestOIDC_StartLimits(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newSSO(t, roles())
	for i := range 20 {
		if _, err := s.authn.StartOIDC(ctx, "", origin()); err != nil {
			t.Fatalf("lượt %d: %v", i+1, err)
		}
	}
	var throttled *auth.ThrottledError
	if _, err := s.authn.StartOIDC(ctx, "", origin()); !errors.As(err, &throttled) || throttled.Wait <= 0 {
		t.Fatalf("lượt 21: %v, muốn phải chờ", err)
	}
	if _, err := s.authn.StartOIDC(ctx, "", originFrom(1)); err != nil {
		t.Errorf("địa chỉ khác: %v", err)
	}

	// 21 lượt đang có, thêm cho đủ 10.000.
	exec(t, s.admin, `INSERT INTO siem.oidc_flows (state_sha256, browser_sha256, nonce, verifier, expires_at)
		SELECT sha256(convert_to(i::text, 'UTF8')), sha256('x'), 'n', 'v', now() + interval '1 minute' FROM generate_series(1, 9979) AS i`)
	if _, err := s.authn.StartOIDC(ctx, "", originFrom(2)); !errors.Is(err, auth.ErrBusy) {
		t.Fatalf("bảng đầy: %v, muốn ErrBusy", err)
	}
	exec(t, s.admin, "UPDATE siem.oidc_flows SET expires_at = now() - interval '1 second'")
	if _, err := s.authn.StartOIDC(ctx, "", originFrom(3)); err != nil {
		t.Fatalf("sau khi lượt cũ hết hạn: %v", err)
	}
	if n := s.count(t, "SELECT count(*) FROM siem.oidc_flows"); n != 1 {
		t.Errorf("còn %d lượt, muốn lượt hết hạn được dọn", n)
	}
}

// TestOIDC_DisabledByDefault: Authenticator không có nhà cung cấp thì không có lối nào.
func TestOIDC_DisabledByDefault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	if w.authn.OIDCEnabled() {
		t.Error("OIDCEnabled khi không cấu hình")
	}
	if _, err := w.authn.StartOIDC(t.Context(), "", origin()); !errors.Is(err, auth.ErrNoProvider) {
		t.Errorf("StartOIDC: %v", err)
	}
	if _, err := w.authn.FinishOIDC(t.Context(), auth.OIDCCallback{}, origin()); !errors.Is(err, auth.ErrNoProvider) {
		t.Errorf("FinishOIDC: %v", err)
	}
}
