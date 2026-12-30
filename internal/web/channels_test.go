package web_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler có web.Site làm phần trang, kênh giả. Cất bí mật, kiểm toán và gửi tin thử được thử trên PostgreSQL
// thật ở gói app và notify.

// fakeChannels là web.Channels giả: trả danh sách đã đặt, ghi lại lời gọi đổi kèm form, và trả err, reason đã đặt.
type fakeChannels struct {
	mu       sync.Mutex
	channels []web.Channel
	messages []web.SentMessage
	calls    []string
	form     web.ChannelForm // form của lời gọi thêm hay sửa gần nhất
	within   time.Duration   // hạn của lời gọi thử gần nhất
	err      error           // lỗi của mọi lời gọi đổi
	reason   string          // vì sao tin thử không tới
}

// noChannels trả fakeChannels rỗng, cho những bài không mở trang kênh.
func noChannels() *fakeChannels { return &fakeChannels{} }

// List cài web.Channels.
func (f *fakeChannels) List(context.Context) ([]web.Channel, error) { return f.channels, nil }

// Messages cài web.Channels.
func (f *fakeChannels) Messages(_ context.Context, limit int) ([]web.SentMessage, error) {
	return f.messages[:min(limit, len(f.messages))], nil
}

// call ghi một lời gọi đổi và trả lỗi đã đặt.
func (f *fakeChannels) call(by auth.Principal, what ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, by.Actor+" "+strings.Join(what, " "))
	return f.err
}

// made trả các lời gọi đổi đã ghi.
func (f *fakeChannels) made() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// Add cài web.Channels.
func (f *fakeChannels) Add(_ context.Context, by auth.Principal, _ auth.Origin, name, kind string, in web.ChannelForm) error {
	f.form = in
	return f.call(by, "add", name, kind)
}

// Update cài web.Channels.
func (f *fakeChannels) Update(_ context.Context, by auth.Principal, _ auth.Origin, name string, in web.ChannelForm) error {
	f.form = in
	return f.call(by, "update", name)
}

// SetEnabled cài web.Channels.
func (f *fakeChannels) SetEnabled(_ context.Context, by auth.Principal, _ auth.Origin, name string, on bool) error {
	return f.call(by, "enabled", name, strconv.FormatBool(on))
}

// Test cài web.Channels.
func (f *fakeChannels) Test(_ context.Context, by auth.Principal, _ auth.Origin, name string, within time.Duration) (string, error) {
	f.within = within
	return f.reason, f.call(by, "test", name)
}

// newChannels dựng cổng có trang kênh cho who trên channels.
func newChannels(t *testing.T, who auth.Principal, channels *fakeChannels) (*api.Handler, *fakeDenials) {
	t.Helper()
	denials := &fakeDenials{}
	log := slog.New(slog.DiscardHandler)
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Sources: noSources(), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: channels, Feeds: noFeeds(), Chain: noChain{}, History: &fakeHistory{},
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

// someChannels trả mỗi tình trạng kênh một cái, và mỗi tình trạng tin một cái.
func someChannels() *fakeChannels {
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	return &fakeChannels{
		channels: []web.Channel{
			{Name: "thu", Kind: "email", Target: "sec@example.com", Server: "smtp.example.com:587", User: "bao@example.com", From: "siem@example.com", MinSeverity: 3, Enabled: true, LastOK: &at},
			{Name: "do", Kind: "telegram", Target: "-100123", MinSeverity: 4, UrgentOnly: true, Enabled: true, Red: true, LastError: "http-401"},
			{Name: "tat", Kind: "webhook", Target: "https://hook.example.com", MinSeverity: 1, LastError: "timeout"},
			{Name: "cho", Kind: "slack", Target: "hooks.slack.com", MinSeverity: 1, Enabled: true, LastError: "dns", Waiting: 3, Oldest: at},
			{Name: "moi", Kind: "teams", Target: "vi-du.logic.azure.com", MinSeverity: 1, Enabled: true},
		},
		messages: []web.SentMessage{
			{ID: uuid.New(), Channel: "thu", Subject: "da-di", Created: at, SentAt: &at, Attempts: 1},
			{ID: uuid.New(), Channel: "cho", Subject: "dang-thu", Created: at, Attempts: 2, LastError: "timeout"},
			{ID: uuid.New(), Channel: "tat", Subject: "bi-bo", Created: at, Dropped: &at},
			{ID: uuid.New(), Channel: "moi", Subject: "moi-vao", Created: at},
		},
	}
}

// TestWeb_Channels_Page: trang liệt kê kênh kèm tình trạng và tin mới nhất; ô bí mật luôn trống; chỉ notify.write vào
// được, người khác bị từ chối và để lại dòng kiểm toán.
func TestWeb_Channels_Page(t *testing.T) {
	t.Parallel()
	channels := someChannels()
	h, _ := newChannels(t, adminPrincipal(), channels)
	code, doc, body := page(t, h, "/admin/channels?done=added")
	if code != http.StatusOK {
		t.Fatalf("GET /admin/channels = %d", code)
	}
	for _, want := range []string{
		"Đã thêm kênh", "tốt, gửi được lúc", "ĐỎ, kênh khác đang nhận thay: bên nhận trả mã 401", "đã tắt",
		"đang hỏng: không tìm được tên máy", "chưa thử", "3 tin, cũ nhất", "từ mức 4, chỉ sự cố gấp", "từ mức 3, mọi sự cố",
		"đã gửi lúc", "đang chờ, đã thử 2 lần: bên nhận không trả lời kịp", "đã bỏ lúc", ">đang chờ<",
		"sec@example.com", `value="smtp.example.com:587"`, `value="bao@example.com"`, `value="siem@example.com"`,
		`action="/admin/channels/thu/test"`, `action="/admin/channels/thu/disable"`, `action="/admin/channels/tat/enable"`,
		`href="/admin/channels"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("trang thiếu %q", want)
		}
	}
	// Không ô mật khẩu nào được điền sẵn.
	passwords := 0
	for _, in := range elements(doc, "input") {
		if attr(in, "type") != "password" {
			continue
		}
		passwords++
		if attr(in, "value") != "" || attr(in, "autocomplete") != "new-password" {
			t.Errorf("ô %s điền sẵn hay để trình duyệt tự điền", attr(in, "name"))
		}
	}
	if passwords < 6 {
		t.Errorf("chỉ thấy %d ô mật khẩu", passwords)
	}
	// Form sửa chọn sẵn mức và "chỉ việc gấp" đang có.
	if !strings.Contains(body, `<option value="4" selected>`) || !strings.Contains(body, `<option value="yes" selected>`) {
		t.Error("form sửa không chọn sẵn giá trị đang có")
	}

	for _, who := range []auth.Principal{principal("truc-1", auth.RoleAnalyst), principal("xem-1", auth.RoleViewer), principal("qt-2", auth.RoleAdmin, "web")} {
		channels := someChannels()
		h, denials := newChannels(t, who, channels)
		if code, _, body := page(t, h, "/admin/channels"); code != http.StatusForbidden || strings.Contains(body, "sec@example.com") {
			t.Errorf("%s GET = %d", who.Actor, code)
		}
		for _, path := range []string{"/admin/channels", "/admin/channels/thu", "/admin/channels/thu/enable", "/admin/channels/thu/disable", "/admin/channels/thu/test"} {
			if w := serve(h, request(t, http.MethodPost, path, url.Values{"name": {"x"}}, signedIn)); w.Code != http.StatusForbidden {
				t.Errorf("%s POST %s = %d", who.Actor, path, w.Code)
			}
		}
		if len(channels.made()) != 0 {
			t.Errorf("%s: vẫn gọi %q", who.Actor, channels.made())
		}
		for _, action := range []string{web.ActionChannelAdd, web.ActionChannelUpdate, web.ActionChannelTest} {
			if !slices.ContainsFunc(denials.lines, func(line string) bool { return strings.HasPrefix(line, action+" ") }) {
				t.Errorf("%s: dòng từ chối = %q, muốn có %s", who.Actor, denials.lines, action)
			}
		}
	}
}

// TestWeb_Channels_Forms: mỗi form gọi đúng việc với đúng giá trị rồi chuyển về trang kênh; ô trống không thành giá
// trị, mức và "chỉ việc gấp" để trống là nil.
func TestWeb_Channels_Forms(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		path, location, call string
		form                 url.Values
		want                 web.ChannelForm
	}{
		{
			"/admin/channels", "added", "qt-1 add ops email",
			url.Values{
				"name": {" ops "}, "kind": {"email"}, "target": {" sec@example.com "}, "server": {" smtp.example.com:587 "},
				"user": {" bao@example.com "}, "from": {" siem@example.com "}, "secret": {" mk thu "}, "signing_key": {""},
				"min_severity": {"3"}, "urgent_only": {"no"},
			},
			web.ChannelForm{
				Target: "sec@example.com", Server: "smtp.example.com:587", User: "bao@example.com", From: "siem@example.com",
				Secret: "mk thu", MinSeverity: new(3), UrgentOnly: new(false),
			},
		},
		{
			"/admin/channels", "added", "qt-1 add moc webhook",
			url.Values{"name": {"moc"}, "kind": {"webhook"}, "secret": {"https://h.example.com/x"}, "signing_key": {" khoa co dau cach "}, "min_severity": {""}, "urgent_only": {""}},
			web.ChannelForm{Secret: "https://h.example.com/x", SigningKey: " khoa co dau cach "}, //nolint:gosec // G101: bí mật giả
		},
		{
			"/admin/channels/ops", "updated", "qt-1 update ops",
			url.Values{"min_severity": {"5"}, "urgent_only": {"yes"}},
			web.ChannelForm{MinSeverity: new(5), UrgentOnly: new(true)},
		},
		{"/admin/channels/ops/enable", "enabled", "qt-1 enabled ops true", url.Values{}, web.ChannelForm{}},
		{"/admin/channels/ops/disable", "disabled", "qt-1 enabled ops false", url.Values{}, web.ChannelForm{}},
		{"/admin/channels/ops/test", "tested", "qt-1 test ops", url.Values{}, web.ChannelForm{}},
	} {
		channels := noChannels()
		h, _ := newChannels(t, adminPrincipal(), channels)
		w := serve(h, request(t, http.MethodPost, tt.path, tt.form, signedIn))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/channels?done="+tt.location {
			t.Errorf("%s = %d %q %s", tt.path, w.Code, w.Header().Get("Location"), w.Body)
		}
		if got := channels.made(); !slices.Equal(got, []string{tt.call}) {
			t.Errorf("%s: gọi %q, muốn %q", tt.path, got, tt.call)
		}
		got := channels.form
		same := got.Target == tt.want.Target && got.Server == tt.want.Server && got.User == tt.want.User && got.From == tt.want.From &&
			got.Secret.Reveal() == tt.want.Secret.Reveal() && got.SigningKey.Reveal() == tt.want.SigningKey.Reveal() &&
			equalPtr(got.MinSeverity, tt.want.MinSeverity) && equalPtr(got.UrgentOnly, tt.want.UrgentOnly)
		if !same {
			t.Errorf("%s: form = %+v (%q, %q)", tt.path, got, got.Secret.Reveal(), got.SigningKey.Reveal())
		}
		if strings.HasSuffix(tt.path, "/test") && channels.within != 20*time.Second {
			t.Errorf("hạn chờ tin thử = %s, muốn 20s", channels.within)
		}
	}
}

// equalPtr so hai giá trị có thể vắng.
func equalPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// TestWeb_Channels_Refusals: việc bị từ chối ở lại trang, nói vì sao bằng tiếng Việt, và không trả bí mật vừa gõ về;
// lỗi không do người dùng là 503.
func TestWeb_Channels_Refusals(t *testing.T) {
	t.Parallel()
	const password, key = "mat-khau-bimat", "khoa-ky-bimat-1234" //nolint:gosec // G101: bí mật giả
	form := url.Values{"name": {"ops"}, "kind": {"email"}, "secret": {password}, "signing_key": {key}}
	for name, tt := range map[string]struct {
		path   string
		err    error
		reason string
		status int
		want   string
	}{
		"không có kênh":   {path: "/ops", err: web.ErrNoChannel, status: http.StatusNotFound, want: "không có kênh đó"},
		"trùng tên":       {path: "", err: web.ErrChannelExists, status: http.StatusConflict, want: "đã có kênh mang tên đó"},
		"thiếu bí mật":    {path: "/ops", err: web.ErrSecretNeeded, status: http.StatusUnprocessableEntity, want: "đổi địa chỉ thì phải nhập lại bí mật"},
		"email sai":       {path: "", err: &web.ChannelValueError{Kind: "email", Err: errors.New("x " + password)}, status: http.StatusUnprocessableEntity, want: "máy chủ thư viết dạng máy:cổng"},
		"teams sai":       {path: "", err: &web.ChannelValueError{Kind: "teams", Err: errors.New("x")}, status: http.StatusUnprocessableEntity, want: "luồng Workflows"},
		"loại lạ":         {path: "", err: &web.ChannelValueError{Kind: "sms", Err: errors.New("x")}, status: http.StatusUnprocessableEntity, want: "tên kênh gồm 1 tới 32 ký tự"},
		"kho hỏng":        {path: "", err: errors.New("db " + password), status: http.StatusServiceUnavailable, want: "Chưa làm được"},
		"tắt hỏng":        {path: "/ops/disable", err: web.ErrNoChannel, status: http.StatusNotFound, want: "không có kênh đó"},
		"bật hỏng":        {path: "/ops/enable", err: errors.New("db"), status: http.StatusServiceUnavailable, want: "Chưa làm được"},
		"thử kênh lạ":     {path: "/ops/test", err: web.ErrNoChannel, status: http.StatusNotFound, want: "không có kênh đó"},
		"thử kênh tắt":    {path: "/ops/test", reason: web.TestOff, status: http.StatusUnprocessableEntity, want: "kênh đang tắt"},
		"jobs không chạy": {path: "/ops/test", reason: web.TestNotPickedUp, status: http.StatusUnprocessableEntity, want: "jobs chưa nhặt tin"},
		"chưa trả lời":    {path: "/ops/test", reason: web.TestNoAnswer, status: http.StatusUnprocessableEntity, want: "chưa trả lời trong 20 giây"},
		"bị chặn":         {path: "/ops/test", reason: "blocked", status: http.StatusUnprocessableEntity, want: "địa chỉ nội bộ bị chặn"},
		"mã http":         {path: "/ops/test", reason: "http-403", status: http.StatusUnprocessableEntity, want: "bên nhận trả mã 403"},
		"mã smtp":         {path: "/ops/test", reason: "smtp-535", status: http.StatusUnprocessableEntity, want: "máy chủ thư trả mã 535"},
		"loại lỗi mới":    {path: "/ops/test", reason: "xyz", status: http.StatusUnprocessableEntity, want: "Tin thử không tới nơi: xyz."},
	} {
		channels := noChannels()
		channels.err, channels.reason = tt.err, tt.reason
		h, _ := newChannels(t, adminPrincipal(), channels)
		w := serve(h, request(t, http.MethodPost, "/admin/channels"+tt.path, form, signedIn))
		body := w.Body.String()
		if w.Code != tt.status || !strings.Contains(body, tt.want) {
			t.Errorf("%s: %d, muốn %d có %q\n%s", name, w.Code, tt.status, tt.want, body)
		}
		if strings.Contains(body, password) || strings.Contains(body, key) {
			t.Errorf("%s: trang trả bí mật về", name)
		}
	}

	for name, values := range map[string]url.Values{
		"mức quá cao":  {"min_severity": {"6"}},
		"mức bằng 0":   {"min_severity": {"0"}},
		"mức không số": {"min_severity": {"cao"}},
		"gấp không rõ": {"urgent_only": {"maybe"}},
	} {
		for _, path := range []string{"/admin/channels", "/admin/channels/ops"} {
			channels := noChannels()
			h, _ := newChannels(t, adminPrincipal(), channels)
			w := serve(h, request(t, http.MethodPost, path, values, signedIn))
			if w.Code != http.StatusUnprocessableEntity || len(channels.made()) != 0 {
				t.Errorf("%s %s: %d, gọi %q", name, path, w.Code, channels.made())
			}
		}
	}
}

// TestWeb_EvilStrings_T04_Channels: tiêu đề tin mang giá trị lấy từ log, và đích của kênh do người gõ; không chữ nào
// thành thẻ, thuộc tính hay địa chỉ chạy được.
func TestWeb_EvilStrings_T04_Channels(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	fill := func(value func(i int) string) *fakeChannels {
		f := noChannels()
		for i := range evil {
			v := value(i)
			f.channels = append(f.channels, web.Channel{Name: "k" + strconv.Itoa(i), Kind: "email", Target: v, Server: v, User: v, From: v, MinSeverity: 1, Enabled: true, LastError: v})
			f.messages = append(f.messages, web.SentMessage{ID: uuid.New(), Channel: v, Subject: v, Created: at, Attempts: 1, LastError: v})
		}
		return f
	}
	dirty, _ := newChannels(t, adminPrincipal(), fill(func(i int) string { return evil[i] }))
	clean, _ := newChannels(t, adminPrincipal(), fill(func(int) string { return "lanh" }))
	code, doc, body := page(t, dirty, "/admin/channels")
	if code != http.StatusOK {
		t.Fatalf("= %d %s", code, body)
	}
	_, plain, _ := page(t, clean, "/admin/channels")
	wantInert(t, doc, plain, body)
	if !strings.Contains(body, "nvmd⟨U+202E⟩txt.exe") {
		t.Error("không hiện ký tự giấu mặt thành mã")
	}
}
