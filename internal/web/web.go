// Package web là các trang trình duyệt của siem-go (LLD 07 mục 3.1, 3.4, 3.7, ADR-0019). Trang dựng ở máy chủ bằng
// html/template, tệp tĩnh nhúng trong binary. Gói này khai các đường của nó bằng kiểu api.Route và api là chỗ duy
// nhất kiểm quyền; web không đăng ký đường nào tự mình.
//
// Đây là biên tin cậy B2. Mọi chuỗi trong trang có thể do kẻ tấn công đặt, nên chỉ đi ra qua html/template, không
// bao giờ qua template.HTML, template.JS hay template.URL (golangci-lint chặn).
package web

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

const (
	// maxForm là trần thân của một form (LLD 07 mục 5).
	maxForm = 8 << 10
	// queryTimeout là hạn một lần hỏi PostgreSQL về phiên; loginTimeout gồm cả chờ tới lượt băm.
	queryTimeout = 5 * time.Second
	loginTimeout = 10 * time.Second
	// retryAfter đi trong header Retry-After của mọi trang 503, cùng số với REST.
	retryAfter = "5"
	// homePath là trang đầu sau khi đăng nhập.
	homePath = "/alerts"
)

// Auth là phần đăng nhập mà trang cần. *auth.Authenticator cài nó; bài thử của trang dùng bản giả.
type Auth interface {
	// Login kiểm mật khẩu, rồi tạo phiên hay một bước chờ mã; lỗi như auth.Authenticator.Login.
	Login(ctx context.Context, login string, password logging.Secret, next string, from auth.Origin) (auth.SignIn, error)
	// CompleteLogin kiểm mã cho bước chờ step và tạo phiên; lỗi như auth.Authenticator.CompleteLogin.
	CompleteLogin(ctx context.Context, step, code logging.Secret, from auth.Origin) (auth.CodeLogin, error)
	// BeginEnrolment sinh khoá mã hai lớp cho by; ResumeEnrolment mở lại đúng khoá đó từ ô niêm. Không chạm database.
	BeginEnrolment(by auth.Principal) (auth.Enrolment, error)
	ResumeEnrolment(by auth.Principal, sealed string) (auth.Enrolment, error)
	// Enrol gắn khoá vào tài khoản của by, trả phiên mới và mã khôi phục; lỗi như auth.Authenticator.Enrol, và lỗi không
	// biết đã ghi chưa đi kèm mã.
	Enrol(ctx context.Context, by auth.Principal, sealed string, password, code logging.Secret, from auth.Origin) (auth.Session, []logging.Secret, error)
	// RemoveTOTP gỡ mã hai lớp của by và trả phiên mới; lỗi như auth.Authenticator.RemoveTOTP.
	RemoveTOTP(ctx context.Context, by auth.Principal, password, code logging.Secret, from auth.Origin) (auth.Session, error)
	// Session trả người của token; Principal zero là không có phiên, lỗi là không hỏi được.
	Session(ctx context.Context, token logging.Secret) (auth.Principal, error)
	// Peek như Session nhưng không tính là người đang dùng: cho việc trang tự hỏi lại.
	Peek(ctx context.Context, token logging.Secret) (auth.Principal, error)
	// Logout xoá phiên của token, do by yêu cầu.
	Logout(ctx context.Context, token logging.Secret, by auth.Principal, from auth.Origin) error
	// Sessions trả các phiên còn sống của by; token đánh dấu phiên đang dùng.
	Sessions(ctx context.Context, token logging.Secret, by auth.Principal) ([]auth.SessionInfo, error)
	// CloseOtherSessions đóng mọi phiên của by trừ phiên mang token.
	CloseOtherSessions(ctx context.Context, token logging.Secret, by auth.Principal, from auth.Origin) error
	// ChangePassword đổi mật khẩu của by và trả phiên mới; lỗi như auth.Authenticator.ChangePassword.
	ChangePassword(ctx context.Context, by auth.Principal, current, next logging.Secret, from auth.Origin) (auth.Session, error)
	// Check đọc thử bảng phiên.
	Check(ctx context.Context) error
	// OIDCEnabled cho biết bản cài có đăng nhập qua nhà cung cấp, tức trang đăng nhập có nút đó không.
	OIDCEnabled() bool
	// StartOIDC bắt đầu một lượt đăng nhập qua nhà cung cấp; lỗi như auth.Authenticator.StartOIDC.
	StartOIDC(ctx context.Context, next string, from auth.Origin) (auth.OIDCStart, error)
	// FinishOIDC nhận lượt quay về và tạo phiên; lỗi như auth.Authenticator.FinishOIDC.
	FinishOIDC(ctx context.Context, back auth.OIDCCallback, from auth.Origin) (auth.OIDCLogin, error)
}

// History là chỗ trang hỏi ai đã làm một thao tác. audit.Reader cài nó; bài thử của trang dùng bản giả.
type History interface {
	// ActorOf trả người của dòng kiểm toán mới nhất ghi action thành công lên object, hay rỗng khi không có.
	ActorOf(ctx context.Context, action, object string) (string, error)
	AuditLog
}

// Alerts là phần đọc cảnh báo mà trang cần. *alert.Store cài nó; bài thử của trang dùng bản giả.
type Alerts interface {
	// List trả tối đa limit cảnh báo mà scope được xem, trạng thái status, đứng sau after, mới tạo trước.
	List(ctx context.Context, scope contract.Scope, status alert.Status, after alert.Position, limit int) ([]alert.Alert, error)
	// Counts trả số cảnh báo mỗi trạng thái mà scope được xem, mỗi số tối đa limit.
	Counts(ctx context.Context, scope contract.Scope, limit int) (alert.Counts, error)
	// Get trả cảnh báo mã id, hay alert.ErrNotFound khi không có hay scope không được xem.
	Get(ctx context.Context, scope contract.Scope, id string) (alert.Alert, error)
	// ByEntityValue trả tối đa limit cảnh báo mà scope được xem, có một trường thực thể trong fields bằng value.
	ByEntityValue(ctx context.Context, scope contract.Scope, fields []string, value string, limit int) ([]alert.Alert, error)
}

// Searches là phần câu tìm mà trang cần: đúng các việc của REST, thêm danh sách câu gần đây. *search.Service cài nó.
type Searches interface {
	api.Searches
	// Recent trả tối đa n câu mới nhất của by, mới trước.
	Recent(ctx context.Context, by auth.Principal, n int) ([]search.Search, error)
	// Event trả một sự kiện theo mã và giờ trong những nguồn by được đọc, hay search.ErrNoEvent.
	Event(ctx context.Context, by auth.Principal, at time.Time, id string) (query.Record, error)
}

// Rules là việc trên luật mà trang cần. *api.RuleDesk cài nó, cùng một bàn làm việc với REST: quyền, kiểm toán và lời
// từ chối không thể khác nhau giữa hai cửa. Mọi lỗi trả về là *api.Refused.
type Rules interface {
	List(ctx context.Context) ([]api.RuleInfo, error)
	Get(ctx context.Context, id string) (api.RuleDetail, error)
	Create(ctx context.Context, by api.Caller, source []byte) (api.RuleChange, error)
	Update(ctx context.Context, by api.Caller, id string, source []byte) (api.RuleChange, error)
	// Copy lưu source, sửa từ luật đi kèm id, thành một luật mới.
	Copy(ctx context.Context, by api.Caller, id string, source []byte) (api.RuleChange, error)
	// SetMode đổi chế độ; expect là phiên bản người bấm đang nhìn.
	SetMode(ctx context.Context, by api.Caller, id, to string, expect int32) (api.RuleModeChange, error)
	// Test đặt một lần thử trên log cũ; source rỗng là bản đang lưu.
	Test(ctx context.Context, by api.Caller, id string, days int, source string) (search.Search, error)
	// LibraryList, LibraryGet đọc kho luật đi kèm của các trang /library.
	LibraryList(ctx context.Context, f api.LibraryFilter) (api.LibraryPage, error)
	LibraryGet(ctx context.Context, id string) (api.LibraryRule, error)
	// LibraryAdd thêm đúng một luật của kho vào bộ luật, ở chế độ nháp.
	LibraryAdd(ctx context.Context, by api.Caller, id string) (api.RuleChange, error)
}

// Exceptions là việc trên ngoại lệ mà trang cần. *api.ExceptionDesk cài nó, cùng một bàn làm việc với REST. Mọi lỗi trả
// về là *api.Refused.
type Exceptions interface {
	List(ctx context.Context, by api.Caller) ([]api.ExceptionInfo, error)
	// Draft dựng điều kiện từ một cảnh báo người gọi đã đọc được.
	Draft(ctx context.Context, by api.Caller, a alert.Alert) (api.ExceptionDraft, error)
	Preview(ctx context.Context, by api.Caller, ruleID, condition string) (api.ExceptionPreview, error)
	Create(ctx context.Context, by api.Caller, in api.ExceptionInput) (uuid.UUID, error)
	Disable(ctx context.Context, by api.Caller, id uuid.UUID) error
}

// Sources là việc trên nguồn mà trang cần. *api.SourceDesk cài nó, cùng một bàn làm việc với REST. Mọi lỗi trả về là
// *api.Refused.
type Sources interface {
	List(ctx context.Context, by api.Caller) ([]api.SourceInfo, error)
	Get(ctx context.Context, by api.Caller, id string) (api.SourceInfo, error)
	Options(ctx context.Context) (api.SourceOptions, error)
	Create(ctx context.Context, by api.Caller, in api.SourceSettings) error
	// Update ghi những trường của in khác was.
	Update(ctx context.Context, by api.Caller, was, in api.SourceSettings) error
	// CreateToken cấp token khi nguồn đang có đúng have danh tính; token khác rỗng kèm lỗi là không biết đã ghi chưa.
	CreateToken(ctx context.Context, by api.Caller, id string, have int) (token, short string, err error)
	RevokeToken(ctx context.Context, by api.Caller, id, short string) error
	// AddAddress, RemoveAddress khai và bỏ khai một địa chỉ syslog không mã hoá của nguồn id.
	AddAddress(ctx context.Context, by api.Caller, id, channel, cidr string) error
	RemoveAddress(ctx context.Context, by api.Caller, id, channel, cidr string) error
	// Undeclared trả địa chỉ đang gửi mà chưa được khai; nil khi by không xem mọi nguồn.
	Undeclared(ctx context.Context, by api.Caller) ([]api.UndeclaredSender, error)
	// Weak trả những nguồn trong ids mà by xem được và có khai địa chỉ (danh tính yếu).
	Weak(ctx context.Context, by api.Caller, ids []string) ([]string, error)
}

// Config là phụ thuộc của Site. Mọi trường bắt buộc.
type Config struct {
	Auth Auth
	// Alerts là kho cảnh báo mà các trang đọc.
	Alerts Alerts
	// Triage nhận và đóng cảnh báo cùng dòng kiểm toán: cùng một hàm với REST.
	Triage api.Triage
	// History nói ai đã đóng một cảnh báo, và đọc dòng cho trang /audit.
	History History
	// Chain kiểm chuỗi băm của kiểm toán cho trang /audit.
	Chain Chain
	// People là người, vai trò và khoá API của trang /admin và /me.
	People People
	// Channels là kênh thông báo và tin đã gửi của trang /admin/channels.
	Channels Channels
	// Feeds là các danh sách tải của trang /feeds.
	Feeds Feeds
	// Searches đặt và đọc câu tìm: cùng một dịch vụ với REST.
	Searches Searches
	// Rules là bộ luật của các trang /rules.
	Rules Rules
	// Exceptions là ngoại lệ của trang /exceptions và form tạo từ cảnh báo.
	Exceptions Exceptions
	// Sources là nguồn và token của các trang /sources.
	Sources Sources
	// Parsers là parser của các trang /parsers.
	Parsers Parsers
	// Health là số của trang /health.
	Health Health
	// Dashboards là các trang bảng số: cùng một dịch vụ với REST, thêm phần ghi mà REST không có.
	Dashboards api.WebDashboards
	// Coverage là số của trang /coverage: cùng một bàn đọc với REST.
	Coverage api.Coverage
	// InstallID là mã bản cài; tám ký tự đầu vào tên cookie.
	InstallID uuid.UUID
	// Secure là true khi cổng chạy TLS: cookie mang tiền tố __Host- và cờ Secure (LLD 10 mục 3.3).
	Secure bool
	// Metrics nhận siem_login_total.
	Metrics prometheus.Registerer
	Log     *slog.Logger
}

// Site là phần trang của cổng api; nó cài api.Web. Dùng đồng thời được.
type Site struct {
	auth       Auth
	alerts     Alerts
	triage     api.Triage
	history    History
	audits     AuditLog
	chain      Chain
	people     People
	channels   Channels
	feeds      Feeds
	searches   Searches
	rules      Rules
	exceptions Exceptions
	sources    Sources
	parsers    Parsers
	healthDesk Health
	dashboards api.WebDashboards
	// coverageDesk là số của trang /coverage.
	coverageDesk api.Coverage
	log          *slog.Logger
	cookie       string // tên cookie phiên
	step         string // tên cookie của bước chờ mã hai lớp
	flow         string // tên cookie của một lượt đăng nhập qua nhà cung cấp
	secure       bool   // cổng chạy TLS
	logins       *prometheus.CounterVec
	pages        pages
	assets       map[string]asset // tên tệp dưới /static/
}

var (
	_ api.Web    = (*Site)(nil)
	_ Auth       = (*auth.Authenticator)(nil)
	_ Alerts     = (*alert.Store)(nil)
	_ History    = audit.Reader{}
	_ Chain      = (*audit.Checker)(nil)
	_ People     = (*auth.Directory)(nil)
	_ Searches   = (*search.Service)(nil)
	_ Rules      = (*api.RuleDesk)(nil)
	_ Exceptions = (*api.ExceptionDesk)(nil)
	_ Sources    = (*api.SourceDesk)(nil)
	_ Parsers    = (*api.ParserDesk)(nil)
	_ Health     = (*api.HealthDesk)(nil)
)

// New đọc các mẫu và tệp tĩnh nhúng trong binary. Lỗi khi thiếu phụ thuộc hay mẫu viết sai, tức lúc khởi động chứ
// không ở yêu cầu đầu tiên.
func New(cfg Config) (*Site, error) {
	if cfg.Auth == nil || cfg.Alerts == nil || cfg.Triage == nil || cfg.History == nil || cfg.Searches == nil ||
		cfg.Rules == nil || cfg.Exceptions == nil || cfg.Sources == nil || cfg.Parsers == nil || cfg.Health == nil || cfg.Dashboards == nil || cfg.Coverage == nil || cfg.Chain == nil || cfg.People == nil || cfg.Channels == nil || cfg.Feeds == nil ||
		cfg.Metrics == nil || cfg.Log == nil || cfg.InstallID == uuid.Nil {
		return nil, errors.New("web: Auth, Alerts, Triage, History, Chain, People, Channels, Feeds, Searches, Rules, Exceptions, Sources, Parsers, Health, Dashboards, Coverage, InstallID, Metrics and Log are required")
	}
	p, err := parsePages()
	if err != nil {
		return nil, err
	}
	a, err := loadAssets()
	if err != nil {
		return nil, err
	}
	logins := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_login_total",
		Help: "Password logins on the web pages by result.",
	}, []string{"result"})
	if err := cfg.Metrics.Register(logins); err != nil {
		return nil, fmt.Errorf("register login metric: %w", err)
	}
	return &Site{
		auth: cfg.Auth, alerts: cfg.Alerts, triage: cfg.Triage, history: cfg.History, audits: cfg.History, chain: cfg.Chain, people: cfg.People, channels: cfg.Channels, feeds: cfg.Feeds,
		searches: cfg.Searches, rules: cfg.Rules, exceptions: cfg.Exceptions, sources: cfg.Sources, parsers: cfg.Parsers, healthDesk: cfg.Health, log: cfg.Log,
		dashboards: cfg.Dashboards, coverageDesk: cfg.Coverage,
		cookie: cookieName("siem_session", cfg.InstallID, cfg.Secure), step: cookieName("siem_step", cfg.InstallID, cfg.Secure),
		flow:   cookieName("siem_oidc", cfg.InstallID, cfg.Secure),
		secure: cfg.Secure, logins: logins, pages: p, assets: a,
	}, nil
}

// cookieName trả tên đầy đủ của một cookie của bản cài: <base>_<tám ký tự đầu mã bản cài>. Trình duyệt không tách
// cookie theo cổng (RFC 6265 mục 8.5): lab ở 8086 và bản cài hằng ngày ở 8087 cùng là localhost, chung tên thì đăng nhập
// bên này là văng bên kia. Cổng chạy TLS thì thêm tiền tố __Host-: trình duyệt chỉ nhận cookie tên đó khi nó có Secure,
// Path=/ và không có Domain, nên một tên con hay một trang http không ghi đè được nó (T-49). Mọi cookie của phần trang
// lấy tên ở đây và ghi bằng writeCookie.
func cookieName(base string, install uuid.UUID, secure bool) string {
	name := base + "_" + install.String()[:8]
	if secure {
		return "__Host-" + name
	}
	return name
}

// Routes cài api.Web: bảng đường của các trang (LLD 07 mục 3.7).
func (s *Site) Routes() []api.Route {
	return []api.Route{
		{Pattern: "GET /{$}", Perm: auth.SignedIn, Handler: s.home},
		{Pattern: "GET /login", Perm: auth.Public, Handler: s.loginForm},
		{Pattern: "POST /login", Perm: auth.Public, Action: "auth.login", Handler: s.login},
		{Pattern: "GET /login/code", Perm: auth.Public, Handler: s.codeForm},
		{Pattern: "POST /login/code", Perm: auth.Public, Action: auth.ActionCode, Handler: s.loginCode},
		// Hai đường GET: trình duyệt đi bằng link và chuyển hướng, không bằng form (CSP form-action chỉ cho 'self').
		{Pattern: "GET /login/oidc", Perm: auth.Public, Handler: s.oidcStart},
		{Pattern: "GET " + config.CallbackPath, Perm: auth.Public, Handler: s.oidcCallback},
		{Pattern: "POST /logout", Perm: auth.SignedIn, Action: "auth.logout", Setup: true, Handler: s.logout},
		{Pattern: "GET /alerts", Perm: auth.AlertsRead, Handler: s.alertList},
		{Pattern: "GET /alerts/rows", Perm: auth.AlertsRead, Passive: true, Handler: s.alertRows},
		{Pattern: "GET /alerts/{id}", Perm: auth.AlertsRead, Handler: s.alertPage},
		{Pattern: "POST /alerts/{id}/ack", Perm: auth.AlertsTriage, Action: api.ActionAlertAck, Handler: s.alertAck},
		{Pattern: "POST /alerts/{id}/close", Perm: auth.AlertsTriage, Action: api.ActionAlertClose, Handler: s.alertClose},
		{Pattern: "GET /search", Perm: auth.EventsSearch, Handler: s.searchPage},
		{Pattern: "POST /search", Perm: auth.EventsSearch, Action: search.Action, Handler: s.searchCreate},
		{Pattern: "GET /search/{id}", Perm: auth.EventsSearch, Handler: s.searchResult},
		{Pattern: "POST /search/{id}/cancel", Perm: auth.EventsSearch, Action: search.CancelAction, Handler: s.searchCancel},
		{Pattern: "GET /events/{id}", Perm: auth.EventsSearch, Handler: s.eventPage},
		{Pattern: "GET /help/query", Perm: auth.EventsSearch, Handler: s.queryHelp},
		{Pattern: "POST /saved-searches", Perm: auth.EventsSearch, Action: search.SaveAction, Handler: s.searchSave},
		{Pattern: "POST /saved-searches/{id}/delete", Perm: auth.EventsSearch, Action: search.UnsaveAction, Handler: s.searchUnsave},
		{Pattern: "GET /rules", Perm: auth.RulesRead, Handler: s.ruleList},
		// Không phải /rules/new: "new" là một mã luật hợp lệ, và trang của luật đó phải mở được.
		{Pattern: "GET /new-rule", Perm: auth.RulesDraft, Handler: s.ruleNew},
		{Pattern: "POST /rules", Perm: auth.RulesDraft, Action: api.ActionRuleCreate, Handler: s.ruleCreate},
		{Pattern: "GET /rules/{id}", Perm: auth.RulesRead, Handler: s.rulePage},
		{Pattern: "POST /rules/{id}", Perm: auth.RulesDraft, Action: api.ActionRuleUpdate, Handler: s.ruleSave},
		{Pattern: "POST /rules/{id}/copy", Perm: auth.RulesDraft, Action: api.ActionRuleCreate, Handler: s.ruleCopy},
		{Pattern: "POST /rules/{id}/mode", Perm: auth.RulesPublish, Action: api.ActionRuleMode, Handler: s.ruleMode},
		{Pattern: "POST /rules/{id}/test", Perm: auth.RulesDraft, Action: search.Action, Handler: s.ruleTest},
		{Pattern: "GET /rules/{id}/test/{search}", Perm: auth.RulesDraft, Handler: s.ruleTestPage},
		// Không nằm dưới /rules: "library" là một mã luật hợp lệ. Không có đường thêm nhiều luật (ADR-0058).
		{Pattern: "GET /library", Perm: auth.RulesRead, Handler: s.libraryList},
		{Pattern: "GET /library/{id}", Perm: auth.RulesRead, Handler: s.libraryPage},
		{Pattern: "POST /library/{id}", Perm: auth.RulesDraft, Action: api.ActionRuleCreate, Handler: s.libraryAdd},
		{Pattern: "GET /exceptions", Perm: auth.RulesRead, Handler: s.exceptionList},
		{Pattern: "GET /new-exception", Perm: auth.ExceptionsWrite, Handler: s.exceptionNew},
		{Pattern: "POST /exceptions", Perm: auth.ExceptionsWrite, Action: api.ActionExceptionCreate, Handler: s.exceptionCreate},
		{Pattern: "POST /exceptions/{id}/disable", Perm: auth.ExceptionsWrite, Action: api.ActionExceptionDisable, Handler: s.exceptionDisable},
		{Pattern: "GET /sources", Perm: auth.SourcesRead, Handler: s.sourceList},
		{Pattern: "POST /sources", Perm: auth.SourcesWrite, Action: api.ActionSourceCreate, Handler: s.sourceCreate},
		{Pattern: "GET /sources/{id}", Perm: auth.SourcesRead, Handler: s.sourcePage},
		{Pattern: "POST /sources/{id}", Perm: auth.SourcesWrite, Action: api.ActionSourceUpdate, Handler: s.sourceUpdate},
		{Pattern: "POST /sources/{id}/tokens", Perm: auth.SourcesWrite, Action: api.ActionTokenCreate, Handler: s.sourceToken},
		{Pattern: "POST /sources/{id}/tokens/{token}/revoke", Perm: auth.SourcesWrite, Action: api.ActionTokenRevoke, Handler: s.sourceRevoke},
		{Pattern: "POST /source-addresses", Perm: auth.SourcesWrite, Action: api.ActionAddressAdd, Handler: s.sourceAddressAdd},
		{Pattern: "POST /source-addresses/remove", Perm: auth.SourcesWrite, Action: api.ActionAddressRemove, Handler: s.sourceAddressRemove},
		{Pattern: "GET /parsers", Perm: auth.SourcesWrite, Handler: s.parserList},
		// Không phải /parsers/new: "new" là một id parser hợp lệ.
		{Pattern: "GET /new-parser", Perm: auth.SourcesWrite, Handler: s.parserNew},
		{Pattern: "POST /parser-try", Perm: auth.SourcesWrite, Action: api.ActionParserTry, Handler: s.parserTry},
		{Pattern: "POST /parsers", Perm: auth.SourcesWrite, Action: api.ActionParserAdd, Handler: s.parserAdd},
		{Pattern: "GET /parsers/{id}", Perm: auth.SourcesWrite, Handler: s.parserPage},
		{Pattern: "POST /parsers/{id}", Perm: auth.SourcesWrite, Action: api.ActionParserUpdate, Handler: s.parserSave},
		{Pattern: "GET /dashboards", Perm: auth.EventsSearch, Handler: s.dashboardList},
		// Ghi trang người dùng (ADR-0063): quyền theo chủ trang do dashboard.Service xét ở từng việc.
		{Pattern: "GET /dashboards/new", Perm: auth.EventsSearch, Handler: s.dashboardNew},
		{Pattern: "POST /dashboards/new", Perm: auth.EventsSearch, Action: api.ActionDashboardCreate, Handler: s.dashboardCreate},
		{Pattern: "GET /dashboards/import", Perm: auth.EventsSearch, Handler: s.dashboardImportForm},
		{Pattern: "POST /dashboards/import", Perm: auth.EventsSearch, Action: api.ActionDashboardCreate, Handler: s.dashboardImport},
		{Pattern: "GET /dashboards/{id}/export", Perm: auth.EventsSearch, Handler: s.dashboardExport},
		{Pattern: "POST /dashboards/{id}/share", Perm: auth.EventsSearch, Action: api.ActionDashboardShare, Handler: s.dashboardShare},
		{Pattern: "GET /dashboards/{id}/edit", Perm: auth.EventsSearch, Handler: s.dashboardEdit},
		{Pattern: "POST /dashboards/{id}/edit", Perm: auth.EventsSearch, Action: api.ActionDashboardUpdate, Handler: s.dashboardUpdate},
		{Pattern: "POST /dashboards/{id}/copy", Perm: auth.EventsSearch, Action: api.ActionDashboardCreate, Handler: s.dashboardCopy},
		{Pattern: "POST /dashboards/{id}/delete", Perm: auth.EventsSearch, Action: api.ActionDashboardDelete, Handler: s.dashboardDelete},
		{Pattern: "GET /dashboards/{id}", Perm: auth.EventsSearch, Action: api.ActionDashboardView, Handler: s.dashboardPage},
		{Pattern: "GET /dashboards/{id}/panels", Perm: auth.EventsSearch, Action: api.ActionDashboardView, Passive: true, Handler: s.dashboardPanels},
		{Pattern: "GET /coverage", Perm: auth.EventsSearch, Handler: s.coverage},
		{Pattern: "GET /profiles/{kind}", Perm: auth.EventsSearch, Action: api.ActionDashboardView, Handler: s.profilePage},
		{Pattern: "GET /profiles/{kind}/panels", Perm: auth.EventsSearch, Action: api.ActionDashboardView, Passive: true, Handler: s.profilePanels},
		{Pattern: "GET /health", Perm: auth.HealthRead, Handler: s.health},
		{Pattern: "GET /todo", Perm: auth.HealthRead, Handler: s.todo},
		{Pattern: "GET /admin", Perm: auth.UsersWrite, Handler: s.admin},
		{Pattern: "POST /admin/users", Perm: auth.UsersWrite, Action: auth.ActionUserCreate, Handler: s.createUser},
		{Pattern: "POST /admin/users/{login}/role", Perm: auth.UsersWrite, Action: auth.ActionUserRole, Handler: s.setRole},
		{Pattern: "POST /admin/users/{login}/disable", Perm: auth.UsersWrite, Action: auth.ActionUserDisable, Handler: s.disableUser},
		{Pattern: "POST /admin/users/{login}/enable", Perm: auth.UsersWrite, Action: auth.ActionUserEnable, Handler: s.enableUser},
		{Pattern: "POST /admin/roles", Perm: auth.UsersWrite, Action: auth.ActionRoleCreate, Handler: s.createRole},
		{Pattern: "POST /admin/roles/{id}", Perm: auth.UsersWrite, Action: auth.ActionRoleUpdate, Handler: s.updateRole},
		{Pattern: "POST /admin/keys/{owner}/{name}/revoke", Perm: auth.UsersWrite, Action: auth.ActionKeyRevoke, Handler: s.revokeKey},
		{Pattern: "GET /admin/channels", Perm: auth.NotifyWrite, Handler: s.channelsPage},
		{Pattern: "POST /admin/channels", Perm: auth.NotifyWrite, Action: ActionChannelAdd, Handler: s.addChannel},
		{Pattern: "POST /admin/channels/{name}", Perm: auth.NotifyWrite, Action: ActionChannelUpdate, Handler: s.updateChannel},
		{Pattern: "POST /admin/channels/{name}/enable", Perm: auth.NotifyWrite, Action: ActionChannelUpdate, Handler: s.enableChannel},
		{Pattern: "POST /admin/channels/{name}/disable", Perm: auth.NotifyWrite, Action: ActionChannelUpdate, Handler: s.disableChannel},
		{Pattern: "POST /admin/channels/{name}/test", Perm: auth.NotifyWrite, Action: ActionChannelTest, Handler: s.testChannel},
		{Pattern: "GET /feeds", Perm: auth.RulesRead, Handler: s.feedsPage},
		{Pattern: "POST /feeds/{name}/enable", Perm: auth.RulesPublish, Action: ActionFeedEnable, Handler: s.enableFeed},
		{Pattern: "POST /feeds/{name}/disable", Perm: auth.RulesPublish, Action: ActionFeedDisable, Handler: s.disableFeed},
		{Pattern: "POST /feeds/{name}/key", Perm: auth.RulesPublish, Action: ActionFeedKey, Handler: s.keyFeed},
		{Pattern: "GET /audit", Perm: auth.AuditRead, Handler: s.auditPage},
		{Pattern: "GET /me", Perm: auth.SignedIn, Setup: true, Handler: s.me},
		{Pattern: "POST /me/password", Perm: auth.SignedIn, Action: auth.ActionChangePassword, Setup: true, Handler: s.changePassword},
		{Pattern: "GET /me/totp", Perm: auth.SignedIn, Setup: true, Handler: s.totpPage},
		{Pattern: "POST /me/totp", Perm: auth.SignedIn, Action: auth.ActionEnrolTOTP, Setup: true, Handler: s.enrolTOTP},
		{Pattern: "POST /me/totp/remove", Perm: auth.SignedIn, Action: auth.ActionRemoveTOTP, Handler: s.removeTOTP},
		{Pattern: "POST /me/sessions/close", Perm: auth.SignedIn, Action: auth.ActionCloseSessions, Handler: s.closeSessions},
		{Pattern: "POST /me/keys", Perm: auth.APIKeysOwn, Action: auth.ActionKeyCreate, Handler: s.createKey},
		{Pattern: "POST /me/keys/{name}/revoke", Perm: auth.APIKeysOwn, Action: auth.ActionKeyRevoke, Handler: s.revokeOwnKey},
		{Pattern: "GET /static/{file}", Perm: auth.Public, Handler: s.static},
	}
}

// token trả token phiên trong cookie của r, hay chuỗi rỗng.
func (s *Site) token(r *http.Request) logging.Secret {
	c, err := r.Cookie(s.cookie)
	if err != nil {
		return ""
	}
	return logging.Secret(c.Value)
}

// Session cài api.Web. Không có cookie thì không hỏi PostgreSQL.
func (s *Site) Session(r *http.Request) (auth.Principal, error) { return s.identify(r, s.auth.Session) }

// PassiveSession cài api.Web: như Session nhưng phiên không được tính là vừa dùng, nên màn hình bỏ quên có tự hỏi lại
// vẫn hết hạn sau đúng giờ.
func (s *Site) PassiveSession(r *http.Request) (auth.Principal, error) {
	return s.identify(r, s.auth.Peek)
}

// identify đưa token trong cookie của r cho lookup, với hạn queryTimeout.
func (s *Site) identify(r *http.Request, lookup func(context.Context, logging.Secret) (auth.Principal, error)) (auth.Principal, error) {
	token := s.token(r)
	if token == "" {
		return auth.Principal{}, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	return lookup(ctx, token)
}

// Check cài api.Web.
func (s *Site) Check(ctx context.Context) error {
	if err := s.auth.Check(ctx); err != nil {
		return fmt.Errorf("check session schema: %w", err)
	}
	return nil
}

// setCookie ghi cookie phiên. maxAge âm là bỏ cookie.
func (s *Site) setCookie(w http.ResponseWriter, value string, maxAge int) {
	s.writeCookie(w, s.cookie, value, maxAge)
}

// setStep ghi cookie của bước chờ mã hai lớp, tên riêng để một token chờ mã không bao giờ được đọc như phiên;
// maxAge âm là bỏ cookie.
func (s *Site) setStep(w http.ResponseWriter, value string, maxAge int) {
	s.writeCookie(w, s.step, value, maxAge)
}

// writeCookie ghi một cookie của phần trang, tên lấy từ cookieName; maxAge tính bằng giây, âm là bỏ cookie. Mọi cookie
// đi qua đây để cùng một bộ thuộc tính: HttpOnly, Path=/, SameSite=Lax (chặn cookie đi theo form của trang khác; phần
// "cùng trang mà khác cổng" do CrossOriginProtection chặn), và Secure khi cổng chạy TLS. Cổng không có TLS chỉ nghe
// loopback (T-25), ở đó đặt Secure thì có trình duyệt không lưu cookie. Không đặt HSTS ở đâu cả: nó áp cho cả tên máy,
// mọi cổng, nên ép https lên dịch vụ khác trên cùng máy.
func (s *Site) writeCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure theo cổng; không TLS thì api chỉ nghe loopback (T-25)
		Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	})
}

// origin gói nơi đến của r cho kiểm toán; mã yêu cầu là của server, đã ghi vào header phản hồi.
func origin(w http.ResponseWriter, r *http.Request) auth.Origin {
	from := auth.Origin{RequestID: w.Header().Get("X-Request-Id"), UserAgent: r.UserAgent()}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		from.ClientIP = ap.Addr()
	}
	return from
}

// safeNext trả next nếu nó là một đường trong trang, không thì homePath. next đến từ địa chỉ người khác gửi được, nên
// không được phép dẫn sang máy khác sau khi đăng nhập (T-49). Trình duyệt bỏ tab và xuống dòng trong địa chỉ, và đọc
// "\" như "/", nên "/\evil" hay "/<tab>/evil" đều thành "//evil", tức máy khác.
//
// "\" bị từ chối ở MỌI chỗ trước dấu "?", không chỉ ở ký tự thứ hai: http.Redirect bỏ các đoạn "." và ".." sau khi
// next đã qua hàm này, nên "/a/../\evil" tới trình duyệt thành "/\evil". Không có "\" thì việc bỏ đoạn không bao giờ
// đẻ ra một địa chỉ mở đầu bằng hai dấu gạch.
func safeNext(next string) string {
	path, _, _ := strings.Cut(next, "?")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsRune(path, '\\') ||
		strings.ContainsFunc(next, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return homePath
	}
	if u, err := url.Parse(next); err != nil || u.Scheme != "" || u.Host != "" {
		return homePath
	}
	return next
}

// unavailable cho biết lỗi của auth là tạm thời theo nghĩa người dùng nên thử lại, và câu nói với họ.
func unavailable(err error) string {
	switch {
	case errors.Is(err, auth.ErrBusy):
		return "Hệ thống đang bận kiểm mật khẩu. Thử lại sau vài giây."
	case errors.Is(err, pgdb.ErrCommitUnknown):
		return "Không biết thao tác đã xong chưa. Tải lại trang để xem."
	}
	return "Tạm thời không tới được kho dữ liệu. Phiên đăng nhập của bạn vẫn còn; thử lại sau."
}
