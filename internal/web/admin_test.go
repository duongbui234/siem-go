package web_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler có web.Site làm phần trang, người, khoá và kiểm toán giả. Luật cấp quyền, mật khẩu đầu và quản trị
// cuối được thử trên PostgreSQL thật ở gói auth và ở web_integration_test.go.

// fakePeople là web.People giả: trả danh sách đã đặt, ghi lại lời gọi đổi, và trả err đã đặt cho mọi lời gọi đổi.
type fakePeople struct {
	mu      sync.Mutex
	users   []auth.User
	roles   []auth.Role
	keys    []auth.APIKey
	calls   []string
	err     error // lỗi của mọi lời gọi đổi
	readErr error // lỗi của mọi lời gọi đọc
}

// noPeople trả fakePeople rỗng, cho những bài không mở trang quản trị.
func noPeople() *fakePeople { return &fakePeople{} }

// Users cài web.People.
func (f *fakePeople) Users(context.Context) ([]auth.User, error) { return f.users, f.readErr }

// Roles cài web.People.
func (f *fakePeople) Roles(context.Context) ([]auth.Role, error) { return f.roles, f.readErr }

// Keys cài web.People.
func (f *fakePeople) Keys(_ context.Context, owner string) ([]auth.APIKey, error) {
	var out []auth.APIKey
	for _, k := range f.keys {
		if owner == "" || k.Owner == owner {
			out = append(out, k)
		}
	}
	return out, f.readErr
}

// call ghi một lời gọi đổi và trả lỗi đã đặt.
func (f *fakePeople) call(by auth.Principal, what ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, by.Actor+" "+strings.Join(what, " "))
	return f.err
}

// made trả các lời gọi đổi đã ghi.
func (f *fakePeople) made() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// secret trả bí mật giả đi cùng lỗi đã đặt: lỗi "không biết đã ghi chưa" vẫn kèm bí mật, lỗi khác thì không.
func secret(value string, err error) (logging.Secret, error) {
	if err != nil && err != pgdb.ErrCommitUnknown { //nolint:errorlint // bài thử đặt đúng giá trị này
		return "", err
	}
	return logging.Secret(value), err
}

// CreateUser cài web.People.
func (f *fakePeople) CreateUser(_ context.Context, by auth.Principal, _ auth.Origin, login, role string) (logging.Secret, error) {
	return secret("MATKHAUDAU0123456789", f.call(by, "create", login, role))
}

// SetRole cài web.People.
func (f *fakePeople) SetRole(_ context.Context, by auth.Principal, _ auth.Origin, login, role string) error {
	return f.call(by, "role", login, role)
}

// SetDisabled cài web.People.
func (f *fakePeople) SetDisabled(_ context.Context, by auth.Principal, _ auth.Origin, login string, disabled bool) error {
	if disabled {
		return f.call(by, "disable", login)
	}
	return f.call(by, "enable", login)
}

// CreateRole cài web.People.
func (f *fakePeople) CreateRole(_ context.Context, by auth.Principal, _ auth.Origin, id, like string, sources []string) error {
	if sources == nil {
		return f.call(by, "newrole", id, like, "all")
	}
	return f.call(by, "newrole", id, like, "["+strings.Join(sources, ",")+"]")
}

// UpdateRole cài web.People.
func (f *fakePeople) UpdateRole(_ context.Context, by auth.Principal, _ auth.Origin, id string, c auth.RoleChange) error {
	what := "keep"
	switch {
	case c.AllSources:
		what = "all"
	case c.Sources != nil:
		what = "[" + strings.Join(c.Sources, ",") + "]"
	}
	return f.call(by, "editrole", id, "like="+c.Like, what)
}

// CreateKey cài web.People.
func (f *fakePeople) CreateKey(_ context.Context, by auth.Principal, _ auth.Origin, name string, perms []auth.Permission,
	lifetime time.Duration,
) (logging.Secret, auth.APIKey, error) {
	var text []string
	for _, p := range perms {
		text = append(text, string(p))
	}
	token, err := secret("sgk_khoabimatchiGhiMotLan", f.call(by, "newkey", name, strings.Join(text, ","), lifetime.String()))
	return token, auth.APIKey{Owner: by.Actor, Name: name}, err
}

// RevokeKey cài web.People.
func (f *fakePeople) RevokeKey(_ context.Context, by auth.Principal, _ auth.Origin, owner, name string) error {
	return f.call(by, "revoke", owner, name)
}

// noChain là web.Chain giả: chuỗi liền, không dòng nào.
type noChain struct{}

// Check cài web.Chain.
func (noChain) Check(context.Context) (audit.Report, time.Time, error) {
	return audit.Report{}, time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC), nil
}

// fakeChain là web.Chain giả trả đúng report và err đã đặt.
type fakeChain struct {
	report audit.Report
	err    error
}

// Check cài web.Chain.
func (f fakeChain) Check(context.Context) (audit.Report, time.Time, error) {
	return f.report, time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC), f.err
}

// newAdmin dựng cổng có trang quản trị và kiểm toán cho who.
func newAdmin(t *testing.T, who auth.Principal, people *fakePeople, history *fakeHistory, chain web.Chain) (*api.Handler, *fakeDenials) {
	t.Helper()
	denials := &fakeDenials{}
	log := slog.New(slog.DiscardHandler)
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: people, Channels: noChannels(), Feeds: noFeeds(), Chain: chain, History: history,
		Rules: api.NewRuleDesk(&fakeRules{}, nil, noDenials{}), Exceptions: noExceptions(),
		Auth: sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, Searches: &fakeSearches{},
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: denials, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return h, denials
}

// adminPrincipal là quản trị qt-1.
func adminPrincipal() auth.Principal { return principal("qt-1", auth.RoleAdmin) }

// someone trả một quản trị, một người chờ đổi mật khẩu đầu đã quá hạn, hai vai trò và hai khoá.
func someone() *fakePeople {
	past := time.Now().Add(-time.Hour)
	return &fakePeople{
		users: []auth.User{
			{ID: uuid.New(), Login: "qt-1", Role: auth.RoleAdmin},
			{ID: uuid.New(), Login: "moi-1", Role: "truc-web", MustChangePassword: true, PasswordExpiresAt: past},
			{ID: uuid.New(), Login: "nghi-1", Role: auth.RoleViewer, Disabled: true},
		},
		roles: []auth.Role{
			auth.NewRole(auth.RoleAdmin, nil, nil, true),
			auth.NewRole("truc-web", []string{"alerts.read"}, []string{"web"}, false),
		},
		keys: []auth.APIKey{
			{Owner: "moi-1", Name: "cu", Permissions: []auth.Permission{auth.AlertsRead}, ExpiresAt: past},
			{Owner: "qt-1", Name: "script-1", Permissions: []auth.Permission{auth.AlertsRead}, ExpiresAt: time.Now().Add(time.Hour)},
		},
	}
}

// TestWeb_Admin_Page: trang quản trị liệt kê người, vai trò và khoá của mọi người kèm trạng thái, không có chính khoá;
// chỉ users.write vào được, và người không có quyền để lại dòng kiểm toán.
func TestWeb_Admin_Page(t *testing.T) {
	t.Parallel()
	h, _ := newAdmin(t, adminPrincipal(), someone(), &fakeHistory{}, noChain{})
	w := serve(h, request(t, http.MethodGet, "/admin", nil, signedIn))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /admin = %d", w.Code)
	}
	for _, want := range []string{
		"moi-1", "mật khẩu đầu đã hết hạn", "bị khoá", "truc-web", "dựng sẵn", "script-1", "hết hạn",
		`action="/admin/keys/qt-1/script-1/revoke"`, `action="/admin/users/nghi-1/enable"`, `action="/admin/users/qt-1/disable"`,
		`href="/admin"`, `href="/audit"`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("trang thiếu %q", want)
		}
	}
	if strings.Contains(w.Body.String(), `action="/admin/keys/moi-1/cu/revoke"`) {
		t.Error("khoá đã hết hạn vẫn có nút thu hồi")
	}

	for name, who := range map[string]auth.Principal{
		"analyst": principal("truc-1", auth.RoleAnalyst),
		"viewer":  principal("xem-1", auth.RoleViewer),
	} {
		h, denials := newAdmin(t, who, someone(), &fakeHistory{}, noChain{})
		for _, path := range []string{"/admin", "/audit"} {
			if w := serve(h, request(t, http.MethodGet, path, nil, signedIn)); w.Code != http.StatusForbidden {
				t.Errorf("%s GET %s = %d, muốn 403", name, path, w.Code)
			}
		}
		if w := serve(h, request(t, http.MethodPost, "/admin/users", url.Values{"login": {"a1"}, "role": {"viewer"}}, signedIn)); w.Code != http.StatusForbidden {
			t.Errorf("%s POST /admin/users = %d, muốn 403", name, w.Code)
		}
		if got := denials.lines; !slices.Contains(got, "user.create ") {
			t.Errorf("%s: dòng từ chối = %q, muốn có user.create", name, got)
		}
	}
}

// TestWeb_Admin_EmergencyAccount: tài khoản khẩn cấp được gọi tên trên trang, không có form đổi vai trò, nhưng vẫn khoá
// được.
func TestWeb_Admin_EmergencyAccount(t *testing.T) {
	t.Parallel()
	people := someone()
	people.users = append(people.users, auth.User{ID: uuid.New(), Login: "khan-cap", Role: auth.RoleAdmin, Emergency: true, HasTOTP: true})
	h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
	body := serve(h, request(t, http.MethodGet, "/admin", nil, signedIn)).Body.String()
	if !strings.Contains(body, "khẩn cấp") || !strings.Contains(body, `action="/admin/users/khan-cap/disable"`) {
		t.Errorf("trang thiếu nhãn khẩn cấp hay nút khoá")
	}
	if strings.Contains(body, `action="/admin/users/khan-cap/role"`) || !strings.Contains(body, `action="/admin/users/qt-1/role"`) {
		t.Errorf("form đổi vai trò: tài khoản khẩn cấp không được có, người khác vẫn có")
	}
}

// TestWeb_Admin_Forms: mỗi form gọi đúng việc với đúng giá trị rồi chuyển về /admin; form vai trò đòi chọn phạm vi
// nguồn, không coi ô trống là "mọi nguồn".
func TestWeb_Admin_Forms(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		path, location, call string
		form                 url.Values
	}{
		{"/admin/users/moi-1/role", "/admin?done=role", "qt-1 role moi-1 analyst", url.Values{"role": {"analyst"}}},
		{"/admin/users/moi-1/disable", "/admin?done=disabled", "qt-1 disable moi-1", url.Values{}},
		{"/admin/users/nghi-1/enable", "/admin?done=enabled", "qt-1 enable nghi-1", url.Values{}},
		{"/admin/roles", "/admin?done=newrole", "qt-1 newrole xem viewer [web]", url.Values{"id": {"xem"}, "like": {"viewer"}, "scope": {"some"}, "source": {"web"}}},
		{"/admin/roles", "/admin?done=newrole", "qt-1 newrole xem viewer []", url.Values{"id": {"xem"}, "like": {"viewer"}, "scope": {"some"}}},
		{"/admin/roles", "/admin?done=newrole", "qt-1 newrole xem analyst all", url.Values{"id": {"xem"}, "like": {"analyst"}, "scope": {"all"}, "source": {"web"}}},
		{"/admin/roles/truc-web", "/admin?done=updatedrole", "qt-1 editrole truc-web like=analyst keep", url.Values{"like": {"analyst"}, "scope": {""}, "source": {"web"}}},
		{"/admin/roles/truc-web", "/admin?done=updatedrole", "qt-1 editrole truc-web like= [web]", url.Values{"like": {""}, "scope": {"some"}, "source": {"web"}}},
		{"/admin/keys/moi-1/cu/revoke", "/admin?done=revoked", "qt-1 revoke moi-1 cu", url.Values{}},
	} {
		people := someone()
		h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
		w := serve(h, request(t, http.MethodPost, tt.path, tt.form, signedIn))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != tt.location {
			t.Errorf("%s: %d %q, muốn 303 %q", tt.path, w.Code, w.Header().Get("Location"), tt.location)
		}
		if got := people.made(); !slices.Equal(got, []string{tt.call}) {
			t.Errorf("%s: gọi %q, muốn %q", tt.path, got, tt.call)
		}
	}

	people := someone()
	h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
	for name, form := range map[string]url.Values{
		"không chọn phạm vi": {"id": {"xem"}, "like": {"viewer"}, "source": {"web"}},
		"giữ nguyên khi tạo": {"id": {"xem"}, "like": {"viewer"}, "scope": {""}},
		"phạm vi lạ":         {"id": {"xem"}, "like": {"viewer"}, "scope": {"moi-thu"}},
	} {
		if w := serve(h, request(t, http.MethodPost, "/admin/roles", form, signedIn)); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d, muốn 422", name, w.Code)
		}
	}
	if got := people.made(); len(got) != 0 {
		t.Errorf("form thiếu phạm vi vẫn gọi %q", got)
	}
}

// TestWeb_Admin_Refusals: lỗi của auth thành mã HTTP đúng loại, người dùng ở nguyên trang quản trị với câu nói vì sao;
// khoá và hạ quản trị cuối ra 409.
func TestWeb_Admin_Refusals(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]struct {
		status int
		text   string
	}{
		auth.ErrLastAdmin:     {http.StatusConflict, "quản trị viên cuối cùng"},
		auth.ErrCannotGrant:   {http.StatusForbidden, "chính bạn không có"},
		auth.ErrExists:        {http.StatusConflict, "tên đó đã có"},
		auth.ErrNotFound:      {http.StatusNotFound, "không có người"},
		auth.ErrUnknownRole:   {http.StatusUnprocessableEntity, "không có vai trò đó"},
		auth.ErrBuiltinRole:   {http.StatusConflict, "dựng sẵn không sửa được"},
		auth.ErrBadName:       {http.StatusUnprocessableEntity, "tên gồm a-z"},
		auth.ErrUnknownSource: {http.StatusUnprocessableEntity, "nguồn không tồn tại"},
		auth.ErrEmergency:     {http.StatusConflict, "tài khoản khẩn cấp"},
		pgdb.ErrCommitUnknown: {http.StatusServiceUnavailable, "không biết đã ghi hay chưa"},
		context.Canceled:      {http.StatusServiceUnavailable, "Tạm thời không tới được"},
	} {
		people := someone()
		people.err = err
		h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
		w := serve(h, request(t, http.MethodPost, "/admin/users/qt-1/disable", url.Values{}, signedIn))
		if w.Code != want.status || !strings.Contains(w.Body.String(), want.text) {
			t.Errorf("%v: %d, muốn %d và %q", err, w.Code, want.status, want.text)
		}
	}
	people := someone()
	people.readErr = context.DeadlineExceeded
	h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
	if w := serve(h, request(t, http.MethodGet, "/admin", nil, signedIn)); w.Code != http.StatusServiceUnavailable {
		t.Errorf("PostgreSQL hỏng: %d, muốn 503", w.Code)
	}
}

// TestWeb_Admin_FirstPasswordOnce: thêm người trả 200 kèm mật khẩu đúng một lần, không được giữ lại; không biết đã tạo
// chưa thì vẫn hiện, với mã 503 và lời nhắc; bị từ chối thì không hiện gì.
func TestWeb_Admin_FirstPasswordOnce(t *testing.T) {
	t.Parallel()
	form := url.Values{"login": {" Moi-2 "}, "role": {"viewer"}}
	for _, tt := range []struct {
		name   string
		err    error
		status int
		shown  bool
	}{
		{"tạo được", nil, http.StatusOK, true},
		{"không biết đã ghi chưa", pgdb.ErrCommitUnknown, http.StatusServiceUnavailable, true},
		{"gửi lại form", auth.ErrExists, http.StatusConflict, false},
	} {
		people := someone()
		people.err = tt.err
		h, _ := newAdmin(t, adminPrincipal(), people, &fakeHistory{}, noChain{})
		w := serve(h, request(t, http.MethodPost, "/admin/users", form, signedIn))
		if w.Code != tt.status || strings.Contains(w.Body.String(), "MATKHAUDAU") != tt.shown {
			t.Errorf("%s: %d, hiện mật khẩu %v", tt.name, w.Code, strings.Contains(w.Body.String(), "MATKHAUDAU"))
		}
		if tt.shown && (w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), "moi-2")) {
			t.Errorf("%s: Cache-Control %q", tt.name, w.Header().Get("Cache-Control"))
		}
		if got := people.made(); !slices.Equal(got, []string{"qt-1 create moi-2 viewer"}) {
			t.Errorf("%s: gọi %q", tt.name, got)
		}
	}
}

// TestWeb_Me_Keys: người thường thấy khoá của chính mình ở /me, tạo và thu hồi được; viewer không có phần khoá và
// không gọi được.
func TestWeb_Me_Keys(t *testing.T) {
	t.Parallel()
	// Quản trị có mọi quyền, nên đây là chỗ thấy được ba quyền chỉ dùng trên trang không được mời chọn cho khoá.
	admin, _ := newAdmin(t, adminPrincipal(), someone(), &fakeHistory{}, noChain{})
	offered := serve(admin, request(t, http.MethodGet, "/me", nil, signedIn)).Body.String()
	for _, webOnly := range []string{"apikeys.own", "users.write", "notify.write"} {
		if strings.Contains(offered, `value="`+webOnly+`"`) {
			t.Errorf("/me mời quản trị chọn %s cho khoá", webOnly)
		}
	}
	if !strings.Contains(offered, `value="sources.write"`) {
		t.Error("/me không mời quản trị chọn sources.write")
	}
	people := someone()
	h, _ := newAdmin(t, principal("moi-1", auth.RoleAnalyst), people, &fakeHistory{}, noChain{})
	w := serve(h, request(t, http.MethodGet, "/me", nil, signedIn))
	body := w.Body.String()
	for _, want := range []string{"Khoá API của tôi", "cu", `value="alerts.read"`} {
		if !strings.Contains(body, want) {
			t.Errorf("/me thiếu %q", want)
		}
	}
	// Khoá của người khác không hiện, và ba quyền chỉ dùng trên trang không được mời chọn.
	for _, hidden := range []string{"script-1", `value="apikeys.own"`, `value="users.write"`, `value="notify.write"`} {
		if strings.Contains(body, hidden) {
			t.Errorf("/me có %q", hidden)
		}
	}

	form := url.Values{"name": {" bot "}, "perm": {"alerts.read", "events.search"}, "days": {"30"}}
	w = serve(h, request(t, http.MethodPost, "/me/keys", form, signedIn))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "sgk_khoabimat") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("tạo khoá: %d", w.Code)
	}
	w = serve(h, request(t, http.MethodPost, "/me/keys/cu/revoke", url.Values{}, signedIn))
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me?revoked=1" {
		t.Errorf("thu hồi: %d %q", w.Code, w.Header().Get("Location"))
	}
	want := []string{"moi-1 newkey bot alerts.read,events.search 720h0m0s", "moi-1 revoke moi-1 cu"}
	if got := people.made(); !slices.Equal(got, want) {
		t.Errorf("gọi %q, muốn %q", got, want)
	}

	for name, days := range map[string]string{"không phải số": "x", "không": "0", "quá một năm": "366"} {
		form.Set("days", days)
		if w := serve(h, request(t, http.MethodPost, "/me/keys", form, signedIn)); w.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d, muốn 422", name, w.Code)
		}
	}
	if got := people.made(); len(got) != 2 {
		t.Errorf("hạn sai vẫn gọi: %q", got)
	}

	viewer := someone()
	h, _ = newAdmin(t, principal("xem-1", auth.RoleViewer), viewer, &fakeHistory{}, noChain{})
	if w := serve(h, request(t, http.MethodGet, "/me", nil, signedIn)); strings.Contains(w.Body.String(), "Khoá API") {
		t.Error("viewer thấy phần khoá API")
	}
	if w := serve(h, request(t, http.MethodPost, "/me/keys", form, signedIn)); w.Code != http.StatusForbidden {
		t.Errorf("viewer tạo khoá: %d, muốn 403", w.Code)
	}
	if got := viewer.made(); len(got) != 0 {
		t.Errorf("viewer gọi được %q", got)
	}
}

// TestWeb_FirstPassword_OnlyChangeAndLogout: người còn mật khẩu đầu đi đâu cũng về /me; /me chỉ có form đổi mật khẩu,
// không có mục nào trên thanh đầu, không có phiên hay khoá; đăng xuất được.
func TestWeb_FirstPassword_OnlyChangeAndLogout(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{ID: uuid.New(), Login: "moi-1", MustChangePassword: true},
		auth.NewRole(auth.RoleAdmin, nil, nil, true))
	people := someone()
	h, denials := newAdmin(t, who, people, &fakeHistory{}, noChain{})
	for _, target := range []string{"/", "/alerts", "/admin", "/audit", "/sources", "/khong-co"} {
		w := serve(h, request(t, http.MethodGet, target, nil, signedIn))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me" {
			t.Errorf("GET %s = %d %q, muốn 303 /me", target, w.Code, w.Header().Get("Location"))
		}
	}
	for _, target := range []string{"/admin/users", "/me/keys", "/me/sessions/close"} {
		w := serve(h, request(t, http.MethodPost, target, url.Values{}, signedIn))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/me" {
			t.Errorf("POST %s = %d %q, muốn 303 /me", target, w.Code, w.Header().Get("Location"))
		}
	}
	w := serve(h, request(t, http.MethodGet, "/me", nil, signedIn))
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `action="/me/password"`) || !strings.Contains(body, `action="/logout"`) {
		t.Fatalf("GET /me = %d", w.Code)
	}
	for _, hidden := range []string{`href="/alerts"`, `href="/admin"`, "Phiên đang mở", "Khoá API"} {
		if strings.Contains(body, hidden) {
			t.Errorf("/me của người chưa đổi mật khẩu có %q", hidden)
		}
	}
	if w := serve(h, request(t, http.MethodPost, "/logout", url.Values{}, signedIn)); w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(w.Header().Get("Location"), "/login") {
		t.Errorf("đăng xuất = %d %q", w.Code, w.Header().Get("Location"))
	}
	if len(people.made()) != 0 || len(denials.lines) != 0 {
		t.Errorf("gọi %q, từ chối %q", people.made(), denials.lines)
	}
}

// TestWeb_Audit_Page: trang kiểm toán đưa đúng bộ lọc cho kho (giờ đọc theo múi giờ người xem), đi tiếp được về dòng cũ,
// hiện dải đỏ khi chuỗi gãy, và nói chưa kiểm được thay vì nói liền.
func TestWeb_Audit_Page(t *testing.T) {
	t.Parallel()
	who := adminPrincipal()
	who.TimeZone = "Asia/Ho_Chi_Minh"
	rows := make([]audit.Row, 101)
	for i := range rows {
		rows[i] = audit.Row{Seq: int64(200 - i), Actor: "qt-1", Action: "user.create", Object: "moi-1", Result: audit.OK}
	}
	rows[0].Detail, rows[0].Result = `{"role":"viewer"}`, audit.Denied
	history := &fakeHistory{rows: rows}
	h, _ := newAdmin(t, who, someone(), history, noChain{})
	w := serve(h, request(t, http.MethodGet, "/audit?actor=+qt-1+&action=user.create&from=2026-12-28T09:00&to=2026-12-28T10:00&before=300", nil, signedIn))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /audit = %d", w.Code)
	}
	want := audit.Filter{
		Actor: "qt-1", Action: "user.create", Before: 300, Limit: 101,
		From: time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 28, 3, 0, 0, 0, time.UTC),
	}
	got := history.filter()
	if got.Actor != want.Actor || got.Action != want.Action || got.Before != want.Before || got.Limit != want.Limit ||
		!got.From.Equal(want.From) || !got.To.Equal(want.To) {
		t.Errorf("bộ lọc = %+v, muốn %+v", got, want)
	}
	body := w.Body.String()
	for _, part := range []string{
		"Chuỗi kiểm toán liền", `{&#34;role&#34;:&#34;viewer&#34;}`, "<strong>denied</strong>", "before=101", `value=" qt-1 "`,
	} {
		if !strings.Contains(body, part) {
			t.Errorf("trang thiếu %q", part)
		}
	}
	if strings.Contains(body, `class="alarm"`) || strings.Count(body, "<td>moi-1</td>") != 100 {
		t.Errorf("chuỗi liền mà có dải đỏ, hay không đúng 100 dòng")
	}

	for name, tt := range map[string]struct {
		chain web.Chain
		want  string
		red   bool
	}{
		"gãy":             {fakeChain{report: audit.Report{Rows: 3, Broken: 4, Reason: "the row is missing"}}, "GÃY ở dòng 4: dòng đó đã mất", true},
		"không kiểm được": {fakeChain{err: context.DeadlineExceeded}, "Chưa kiểm được chuỗi", false},
	} {
		h, _ := newAdmin(t, who, someone(), &fakeHistory{}, tt.chain)
		w := serve(h, request(t, http.MethodGet, "/audit", nil, signedIn))
		body := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(body, tt.want) || strings.Contains(body, `class="alarm"`) != tt.red ||
			strings.Contains(body, "Chuỗi kiểm toán liền") {
			t.Errorf("%s: %d\n%s", name, w.Code, body)
		}
	}

	bad := &fakeHistory{}
	h, _ = newAdmin(t, who, someone(), bad, noChain{})
	for _, target := range []string{"/audit?from=hom-qua", "/audit?before=-1", "/audit?before=x"} {
		if w := serve(h, request(t, http.MethodGet, target, nil, signedIn)); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, muốn 400", target, w.Code)
		}
	}
	if bad.filter().Limit != 0 {
		t.Error("bộ lọc hỏng mà vẫn hỏi kho")
	}
}

// TestWeb_EvilStrings_T04_Admin: tên người, vai trò, khoá và dòng kiểm toán có thể mang chữ của kẻ tấn công; không chữ
// nào thành thẻ hay thuộc tính, và ký tự giấu mặt hiện ra thành mã.
func TestWeb_EvilStrings_T04_Admin(t *testing.T) {
	t.Parallel()
	const evil = "\"><script>alert(1)</script>\u202e"
	people := &fakePeople{
		users: []auth.User{{Login: evil, Role: evil}},
		roles: []auth.Role{auth.NewRole(evil, []string{"alerts.read"}, []string{evil}, false)},
		keys:  []auth.APIKey{{Owner: evil, Name: evil, ExpiresAt: time.Now().Add(time.Hour)}},
	}
	history := &fakeHistory{rows: []audit.Row{{Seq: 1, Actor: evil, Action: evil, Object: evil, Result: audit.OK, Detail: evil, ClientIP: evil}}}
	who := adminPrincipal()
	h, _ := newAdmin(t, who, people, history, noChain{})
	for _, target := range []string{"/admin", "/audit?actor=" + url.QueryEscape(evil)} {
		w := serve(h, request(t, http.MethodGet, target, nil, signedIn))
		body := w.Body.String()
		if w.Code != http.StatusOK || strings.Contains(body, "<script>alert") || strings.Contains(body, "\u202e") {
			t.Errorf("%s: %d, chữ xấu lọt ra", target, w.Code)
		}
		if !strings.Contains(body, "U+202E") {
			t.Errorf("%s: không hiện ký tự giấu mặt thành mã", target)
		}
	}
}
