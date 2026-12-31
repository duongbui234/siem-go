// Package api là target api: cổng HTTP của người dùng (LLD 04 mục 3.5, LLD 07 mục 3.2). Nó phục vụ REST dưới /v1/
// (danh sách, chi tiết, nhận và đóng cảnh báo) và các trang mà phần Web đưa vào. Mọi đường nằm trong một bảng Route,
// ghi rõ cần quyền gì, và Mount là chỗ duy nhất kiểm quyền. Người gọi là chủ của một khoá API (T-25) hay người của một
// phiên đăng nhập; phạm vi nguồn của họ đi vào mọi câu đọc và đổi cảnh báo.
//
// Đây là biên tin cậy B2: chưa biết là ai thì không biết đường dẫn hay tham số có đúng không. Trước cả việc hỏi là
// ai, yêu cầu phải mang Host của bản cài (loopback, hay tên trong chứng chỉ khi có TLS) và không được là yêu cầu do
// trang khác gửi (T-49).
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

const (
	defaultLimit = 50
	maxLimit     = 500
	// maxCloseBody là trần thân của POST close (LLD 04 mục 5); trần ghi chú là MaxNote.
	maxCloseBody = 8 << 10
	// queryTimeout là hạn một lần đọc PostgreSQL, gồm cả chờ kết nối trong pool.
	queryTimeout = 5 * time.Second
	// retryAfter đi trong header Retry-After của mọi 503: đủ lâu để một client viết vội không dội
	// PostgreSQL đang dậy, đủ ngắn để người bấm lại không phải chờ.
	retryAfter = "5"
	// statusClientClosed chỉ có trong log và metric (quy ước của nginx): client đã đi trước khi
	// có phản hồi. Không gộp vào 5xx, để biểu đồ lỗi chỉ đếm lỗi của siem-go.
	statusClientClosed = 499
	timeFormat         = "2006-01-02T15:04:05.000Z"
)

// Alerts là phần đọc của kho mà API cần. Interface để test chứng minh yêu cầu bị từ chối không chạm kho. Phần đổi
// dữ liệu là Triage.
type Alerts interface {
	// List trả tối đa limit cảnh báo mà scope được xem, có trạng thái status (rỗng: mọi trạng thái), đứng sau after,
	// mới tạo trước.
	List(ctx context.Context, scope contract.Scope, status alert.Status, after alert.Position, limit int) ([]alert.Alert, error)
	// Get trả cảnh báo mã id, hay alert.ErrNotFound khi không có hay scope không được xem.
	Get(ctx context.Context, scope contract.Scope, id string) (alert.Alert, error)
}

// Denials nhận những lần bị từ chối để ghi kiểm toán có trần; *audit.Folder cài nó.
type Denials interface {
	Denied(ctx context.Context, typed string, e audit.Entry)
}

var (
	_ Alerts  = (*alert.Store)(nil)
	_ Denials = (*audit.Folder)(nil)
)

// actionAccessDenied là tên trong kiểm toán cho lần bị từ chối ở một đường chỉ đọc, vốn không có Action.
const actionAccessDenied = "access.denied"

// Web là phần trang trình duyệt của cổng: gói web cài nó, app đưa vào. api không import web. Đường dưới /v1/ không đi
// qua các hàm trả lời ở đây: client của REST luôn nhận problem+json.
type Web interface {
	// Routes là các đường của trang web, nhập vào cùng bảng với REST.
	Routes() []Route
	// Session trả người của phiên đăng nhập mà yêu cầu mang theo. Principal zero là không có phiên; lỗi là không hỏi
	// được.
	Session(r *http.Request) (auth.Principal, error)
	// PassiveSession như Session nhưng không kéo dài phiên: cho đường Passive, tức việc trang tự hỏi lại.
	PassiveSession(r *http.Request) (auth.Principal, error)
	// Refuse, NotFound, MethodNotAllowed trả lời bằng trang, cùng nghĩa với các trường cùng tên của Gate.
	Refuse(w http.ResponseWriter, r *http.Request, who auth.Principal, err error)
	NotFound(w http.ResponseWriter, r *http.Request)
	MethodNotAllowed(w http.ResponseWriter, r *http.Request, allow string)
	// Check đọc thử những bảng mà phần web cần, lúc khởi động.
	Check(ctx context.Context) error
}

// HandlerConfig là phụ thuộc của Handler.
type HandlerConfig struct {
	// Key trả người đứng sau một khoá API (auth.Authenticator.Key); Principal zero là khoá không dùng được, lỗi là
	// không hỏi được. nil: không khoá nào được nhận, mọi yêu cầu mang Authorization nhận 401. Gọi từ goroutine của yêu cầu.
	Key func(ctx context.Context, token logging.Secret) (auth.Principal, error)
	// Alerts là kho cảnh báo, phần đọc.
	Alerts Alerts
	// Searches đặt và đọc câu tìm; nil thì cổng không có đường /v1/searches.
	Searches Searches
	// Dashboards mở trang dashboard; nil thì cổng không có đường /v1/dashboards.
	Dashboards Dashboards
	// Coverage đọc độ phủ ATT&CK, chung với trang; nil thì cổng không có đường /v1/coverage.
	Coverage Coverage
	// Rules đọc và sửa bộ luật; nil thì cổng không có đường /v1/rules.
	Rules Rules
	// ShippedRules là mã các luật đi kèm: PUT của chúng bị từ chối (xem ShippedRules). Trống là không có luật đi kèm.
	ShippedRules []string
	// Samples chạy mẫu của một luật lúc lưu (rulesample.Runner()); rỗng thì chỉ kiểm dạng của mẫu.
	Samples detect.Runner
	// Library trả kho luật đi kèm; nil thì cổng không có đường /v1/library.
	Library Library
	// Exceptions đọc và sửa ngoại lệ của luật; nil thì cổng không có đường /v1/exceptions.
	Exceptions Exceptions
	// Sources làm việc trên nguồn, chung với trang; nil thì cổng không có đường /v1/sources.
	Sources *SourceDesk
	// Health đọc việc cần làm; nil thì cổng không có đường /v1/todo.
	Health *HealthDesk
	// Triage nhận và đóng cảnh báo cùng dòng kiểm toán.
	Triage Triage
	// Denials ghi lần người đã đăng nhập bị từ chối vì thiếu quyền. Bắt buộc.
	Denials Denials
	// Session trả người của phiên đăng nhập mà yêu cầu mang theo; Principal zero là không có phiên, lỗi là không hỏi
	// được. nil: dùng Web.Session, hay không có đăng nhập khi Web cũng nil. Gọi từ goroutine của yêu cầu.
	Session func(r *http.Request) (auth.Principal, error)
	// Web là phần trang trình duyệt; nil thì cổng chỉ có REST.
	Web Web
	// CertCovers báo chứng chỉ TLS đang dùng của cổng có mang tên máy hay địa chỉ IP này không (không cổng, không ngoặc).
	// nil: cổng không có TLS, chỉ nhận Host loopback. Gọi từ goroutine của yêu cầu.
	CertCovers func(host string) bool
	Log        *slog.Logger
	// Seconds nhận thời lượng mỗi yêu cầu theo nhãn code và route; nil thì không đo.
	Seconds prometheus.ObserverVec
	// CursorKey ký con trỏ phân trang; rỗng thì sinh ngẫu nhiên, con trỏ chết cùng tiến trình.
	CursorKey []byte
	// Ready báo kho đã được kiểm (đúng bản cài, đủ bảng). false thì mọi yêu cầu đã xác thực nhận
	// 503. nil: luôn sẵn. Gọi từ goroutine của yêu cầu.
	Ready func() bool
	// StoreUp nhận kết quả của mỗi lần đọc kho: true khi đọc được, false khi kho không tới được.
	// nil thì không báo. Gọi từ goroutine của yêu cầu.
	StoreUp func(up bool)
	// Streams đếm luồng tiến độ đang mở; nil thì không đo.
	Streams prometheus.Gauge
}

// alertIDRe là dạng của mã cảnh báo: SHA-256 viết hex thường.
var alertIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Handler là http.Handler của cổng REST. An toàn khi dùng đồng thời.
type Handler struct {
	key      func(context.Context, logging.Secret) (auth.Principal, error) // nil: không nhận khoá nào
	alerts   Alerts
	searches Searches
	// dashboards mở trang dashboard; nil thì không có đường /v1/dashboards.
	dashboards Dashboards
	coverage   Coverage // nil thì không có đường /v1/coverage
	rules      Rules
	desk       *RuleDesk // việc trên rules, chung với trang luật
	// exceptionDesk làm việc trên ngoại lệ, chung với trang; nil thì không có đường /v1/exceptions.
	exceptionDesk *ExceptionDesk
	sourceDesk    *SourceDesk // nil thì không có đường /v1/sources
	health        *HealthDesk // nil thì không có đường /v1/todo
	triage        Triage
	denials       Denials
	session       func(*http.Request) (auth.Principal, error) // không nil
	passive       func(*http.Request) (auth.Principal, error) // như session nhưng không kéo dài phiên; không nil
	web           Web                                         // nil: chỉ có REST
	certCovers    func(string) bool                           // nil: cổng không có TLS
	origins       *http.CrossOriginProtection
	log           *slog.Logger
	seconds       prometheus.ObserverVec
	cursors       cursorCodec
	ready         func() bool // nil: luôn sẵn
	storeUp       func(bool)  // không nil
	routes        []Route
	mux           *http.ServeMux

	streams     chan struct{}    // mỗi luồng tiến độ đang mở giữ một chỗ
	streamGauge prometheus.Gauge // không nil
	closing     chan struct{}    // đóng khi StopStreams đã được gọi
	stopStreams func()           // đóng closing; gọi nhiều lần được
}

// errNotReady là nguyên nhân của 503 khi kho chưa được kiểm; chỉ đi vào log.
var errNotReady = errors.New("the alert store has not been checked yet")

// unavailable là phản hồi khi không đọc hay ghi được kho: client thử lại sau.
func unavailable(cause error) *apiError {
	return &apiError{
		status: http.StatusServiceUnavailable, kind: contract.ProblemUnavailable,
		title: "Temporarily unable to reach the store", detail: "Try again later", cause: cause,
	}
}

// badParameter là phản hồi 400 cho một tham số sai; detail nói người gọi phải sửa gì.
func badParameter(detail string) *apiError {
	return &apiError{
		status: http.StatusBadRequest, kind: contract.ProblemInvalidParameter,
		title: "Invalid request", detail: detail,
	}
}

// internalError là phản hồi 500; cause chỉ đi vào log.
func internalError(cause error) *apiError {
	return &apiError{
		status: http.StatusInternalServerError, kind: contract.ProblemInternal,
		title: "Internal error", detail: "Report it to the operator with the request_id", cause: cause,
	}
}

// NewHandler kiểm cấu hình, dựng bảng đường và tạo handler của cổng REST. Bảng đường viết sai thì lỗi ngay lúc khởi
// động.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Denials == nil {
		return nil, errors.New("api: Denials is required")
	}
	h := &Handler{
		key:        cfg.Key,
		alerts:     cfg.Alerts,
		searches:   cfg.Searches,
		dashboards: cfg.Dashboards,
		coverage:   cfg.Coverage,
		rules:      cfg.Rules,
		desk: NewRuleDesk(cfg.Rules, cfg.Searches, cfg.Denials, ShippedRules(cfg.ShippedRules), SampleRunner(cfg.Samples),
			SigmaLibrary(cfg.Library)),
		triage:  cfg.Triage,
		denials: cfg.Denials,
		session: cfg.Session,
		web:     cfg.Web,
		origins: http.NewCrossOriginProtection(),
		log:     cfg.Log,
		seconds: cfg.Seconds,
		cursors: cursorCodec{key: cfg.CursorKey},
		ready:   cfg.Ready,
		storeUp: cfg.StoreUp,

		certCovers: cfg.CertCovers,
	}
	if h.storeUp == nil {
		h.storeUp = func(bool) {}
	}
	h.sourceDesk, h.health = cfg.Sources, cfg.Health
	if cfg.Exceptions != nil {
		h.exceptionDesk = NewExceptionDesk(cfg.Exceptions, cfg.Rules, nil, cfg.Denials)
	}
	h.streams = make(chan struct{}, maxStreams)
	if h.streamGauge = cfg.Streams; h.streamGauge == nil {
		h.streamGauge = prometheus.NewGauge(prometheus.GaugeOpts{Name: "unregistered"})
	}
	h.closing = make(chan struct{})
	h.stopStreams = sync.OnceFunc(func() { close(h.closing) })
	switch {
	case h.session != nil:
		h.passive = h.session
	case h.web != nil:
		h.session, h.passive = h.web.Session, h.web.PassiveSession
	default:
		h.session = func(*http.Request) (auth.Principal, error) { return auth.Principal{}, nil }
		h.passive = h.session
	}
	if len(h.cursors.key) == 0 {
		h.cursors.key = make([]byte, sha256.Size)
		if _, err := rand.Read(h.cursors.key); err != nil {
			return nil, fmt.Errorf("generate cursor key: %w", err)
		}
	}
	h.routes = h.table()
	gate := Gate{
		Identify: h.identify, IdentifyPassive: h.identifyPassive, Refuse: h.refuse, Denied: h.denied,
		NotFound: func(w http.ResponseWriter, r *http.Request) {
			if h.page(r) {
				h.web.NotFound(w, r)
				return
			}
			h.reply(w.(*response), r, nil, notFound())
		},
		MethodNotAllowed: func(w http.ResponseWriter, r *http.Request, allow string) {
			if h.page(r) {
				h.web.MethodNotAllowed(w, r, allow)
				return
			}
			h.reply(w.(*response), r, nil, methodNotAllowed(allow))
		},
	}
	mux, err := Mount(h.routes, gate)
	if err != nil {
		return nil, err
	}
	h.mux = mux
	return h, nil
}

// page cho biết r được trả lời bằng trang chứ không bằng problem+json: có phần web và đường không nằm dưới /v1/.
func (h *Handler) page(r *http.Request) bool {
	return h.web != nil && r.URL.Path != "/v1" && !strings.HasPrefix(r.URL.Path, "/v1/")
}

// table là bảng đường của cổng (LLD 07 mục 3.2): mẫu, quyền cần có, tên trong kiểm toán và thân. REST khai ở đây,
// trang khai ở phần web.
func (h *Handler) table() []Route {
	routes := []Route{
		{Pattern: "GET /v1/alerts", Perm: auth.AlertsRead, Handler: h.adapt(h.listAlerts)},
		{Pattern: "GET /v1/alerts/{id}", Perm: auth.AlertsRead, Handler: h.adapt(h.getAlert)},
		{Pattern: "POST /v1/alerts/{id}/ack", Perm: auth.AlertsTriage, Action: ActionAlertAck, Handler: h.adapt(h.ackAlert)},
		{Pattern: "POST /v1/alerts/{id}/close", Perm: auth.AlertsTriage, Action: ActionAlertClose, Handler: h.adapt(h.closeAlert)},
	}
	if h.searches != nil {
		routes = append(routes, h.searchRoutes()...)
	}
	if h.dashboards != nil {
		routes = append(routes, h.dashboardRoutes()...)
	}
	if h.coverage != nil {
		routes = append(routes, h.coverageRoutes()...)
	}
	if h.rules != nil {
		routes = append(routes, h.ruleRoutes()...)
		if h.desk.library != nil {
			routes = append(routes, h.libraryRoutes()...)
		}
	}
	if h.sourceDesk != nil {
		routes = append(routes, h.sourceRoutes()...)
	}
	if h.exceptionDesk != nil {
		routes = append(routes, h.exceptionRoutes()...)
	}
	if h.health != nil {
		routes = append(routes, h.todoRoutes()...)
	}
	if h.web != nil {
		for _, r := range h.web.Routes() {
			// Public và SignedIn là trang của chính việc đăng nhập; còn lại đọc hay đổi dữ liệu của kho.
			if r.Perm != auth.Public && r.Perm != auth.SignedIn {
				r.Handler = h.dataPage(r.Handler)
			}
			routes = append(routes, r)
		}
	}
	return routes
}

// dataPage bọc một trang đọc hay đổi dữ liệu, cho nó hai điều REST vốn có: không phục vụ khi kho chưa được kiểm (nhầm
// database thì trang sẽ hiện cảnh báo của bản cài khác), và kết quả đi vào cùng chỉ số "kho có tới được không".
func (h *Handler) dataPage(next func(http.ResponseWriter, *http.Request, auth.Principal)) func(http.ResponseWriter, *http.Request, auth.Principal) {
	return func(w http.ResponseWriter, r *http.Request, who auth.Principal) {
		if apiErr := h.checkReady(); apiErr != nil {
			h.logCause(r.Context(), h.log.With(logging.KeyRequestID, w.Header().Get("X-Request-Id")), apiErr)
			h.web.Refuse(w, r, who, errNotReady)
			return
		}
		next(w, r, who)
		res, ok := w.(*response)
		switch {
		case !ok || r.Context().Err() != nil:
		case res.status == http.StatusServiceUnavailable:
			h.storeUp(false)
		case res.status < http.StatusBadRequest:
			h.storeUp(true)
		}
	}
}

// Routes trả bản sao bảng đường, cho bài thử đi qua từng dòng.
func (h *Handler) Routes() []Route { return slices.Clone(h.routes) }

// endpoint là thân của một đường REST: trả JSON của phản hồi 200, hay lỗi. by đã qua kiểm quyền.
type endpoint func(r *http.Request, by Caller) ([]byte, *apiError)

// named đưa cho một handler tự viết phản hồi (mã khác 200, hay luồng) người gọi đã gói sẵn như adapt làm.
func (h *Handler) named(serve func(http.ResponseWriter, *http.Request, Caller)) func(http.ResponseWriter, *http.Request, auth.Principal) {
	return func(w http.ResponseWriter, r *http.Request, who auth.Principal) {
		serve(w, r, caller(r, who, w.Header().Get("X-Request-Id")))
	}
}

// adapt biến một endpoint thành handler của Route. w luôn là *response do ServeHTTP đưa vào: ServeMux chuyển nguyên
// w, không bọc.
func (h *Handler) adapt(serve endpoint) func(http.ResponseWriter, *http.Request, auth.Principal) {
	return func(w http.ResponseWriter, r *http.Request, who auth.Principal) {
		body, apiErr := serve(r, caller(r, who, w.Header().Get("X-Request-Id")))
		h.reply(w.(*response), r, body, apiErr)
	}
}

// identify trả người đứng sau r (LLD 08 mục 3.1). Dưới /v1/, có header Authorization thì chỉ khoá API được xét: sai là
// chưa đăng nhập, không thử cookie, để một khoá hỏng không âm thầm thành người của trình duyệt. Còn lại là người của
// phiên. Lỗi là không hỏi được (PostgreSQL chết), trả 503 chứ không 401.
func (h *Handler) identify(r *http.Request) (auth.Principal, error) {
	return h.identifyWith(r, h.session)
}

// identifyPassive như identify nhưng không kéo dài phiên: cho đường Passive, tức việc trang tự hỏi lại.
func (h *Handler) identifyPassive(r *http.Request) (auth.Principal, error) {
	return h.identifyWith(r, h.passive)
}

// identifyWith là identify với cách đọc phiên do người gọi chọn.
func (h *Handler) identifyWith(r *http.Request, session func(*http.Request) (auth.Principal, error)) (auth.Principal, error) {
	if strings.HasPrefix(r.URL.Path, "/v1/") && len(r.Header.Values("Authorization")) > 0 {
		token, ok := bearer(r)
		if !ok || h.key == nil {
			return auth.Principal{}, nil
		}
		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		return h.key(ctx, token)
	}
	return session(r)
}

// bearer lấy token của header Authorization dạng "Bearer <token>". Hai header bị từ chối: proxy phía trước và siem-go
// có thể chọn hai header khác nhau. Khoá được tra bằng băm trong PostgreSQL nên thời gian trả lời không cho biết
// khoá đoán đúng tới đâu (T-25).
func bearer(r *http.Request) (logging.Secret, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	return logging.Secret(token), strings.EqualFold(scheme, "Bearer")
}

// denied ghi kiểm toán cho người đã đăng nhập bị từ chối ở route: việc là Action của đường, vật là mã cảnh báo nếu
// đường có mã đúng dạng. Chữ tự do trong địa chỉ không vào bảng kiểm toán.
func (h *Handler) denied(w http.ResponseWriter, r *http.Request, who auth.Principal, route Route) {
	action := route.Action
	if action == "" {
		action = actionAccessDenied
	}
	object := ""
	if id := r.PathValue("id"); alertIDRe.MatchString(id) || uuid.Validate(id) == nil && len(id) == 36 ||
		detect.ValidID(id) && strings.Contains(route.Pattern, " /v1/rules/") {
		object = id
	}
	by := caller(r, who, w.Header().Get("X-Request-Id"))
	h.denials.Denied(r.Context(), who.Actor, audit.Entry{
		Actor: who.Actor, Action: action, Object: object, ClientIP: by.ClientIP, RequestID: by.RequestID,
	})
}

// refuse trả lời thay cho một đường mà người gọi không được vào: không hỏi được họ là ai thì 503 (không bao giờ 401:
// 401 làm trình duyệt bỏ phiên), chưa đăng nhập thì 401, thiếu quyền thì 403.
func (h *Handler) refuse(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	if h.page(r) {
		if err != nil && r.Context().Err() == nil {
			// storeError báo /readyz biết kho không tới được; trang 503 không nói nguyên nhân, nên ghi ở đây.
			h.logCause(r.Context(), h.log.With(logging.KeyRequestID, w.Header().Get("X-Request-Id")), h.storeError(r.Context(), err))
		}
		h.web.Refuse(w, r, who, err)
		return
	}
	var apiErr *apiError
	switch {
	case err != nil:
		apiErr = h.storeError(r.Context(), err)
	case !who.Known():
		apiErr = &apiError{
			status: http.StatusUnauthorized, kind: contract.ProblemUnauthenticated,
			title: "Not signed in", detail: "Send Authorization: Bearer with a valid token",
		}
	case who.MustChangePassword:
		apiErr = &apiError{
			status: http.StatusForbidden, kind: contract.ProblemForbidden,
			title: "Not allowed", detail: "Change your first password on the web pages before anything else",
		}
	case who.MustEnroll:
		apiErr = &apiError{
			status: http.StatusForbidden, kind: contract.ProblemForbidden,
			title: "Not allowed", detail: "Set up a second factor on the web pages before anything else",
		}
	default:
		apiErr = &apiError{
			status: http.StatusForbidden, kind: contract.ProblemForbidden,
			title: "Not allowed", detail: "Your role does not include this action",
		}
	}
	h.reply(w.(*response), r, nil, apiErr)
}

// Check đọc thử một cảnh báo, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động chứ không ở yêu
// cầu đầu tiên.
func (h *Handler) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if _, err := h.alerts.List(ctx, contract.AllSources(), "", alert.Position{}, 1); err != nil {
		return err
	}
	if h.rules != nil {
		if _, err := h.rules.List(ctx); err != nil {
			return err
		}
	}
	if h.web != nil {
		return h.web.Check(ctx)
	}
	return nil
}

// apiError là phản hồi lỗi: phần client thấy, và cause chỉ đi vào log.
type apiError struct {
	status int
	kind   string // contract.Problem…
	title  string
	detail string
	allow  string // phương thức đúng, cho header Allow của 405
	cause  error
	// Ba trường của câu tìm (LLD 08 mục 3.2), đi vào thân problem khi có.
	position   *int           // vị trí byte của lỗi trong câu
	fields     []FieldProblem // chỗ sai của tệp luật
	hint       string         // viết thế nào cho đúng
	state      string         // trạng thái của câu chưa có kết quả
	retryAfter string         // giá trị Retry-After của 429
}

// notFound là phản hồi cho một đường hay một cảnh báo không có, và cho cảnh báo ngoài phạm vi nguồn của người gọi.
func notFound() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such path or alert"}
}

// methodNotAllowed là phản hồi khi phương thức không nằm trong allow.
func methodNotAllowed(allow string) *apiError {
	return &apiError{
		status: http.StatusMethodNotAllowed, kind: contract.ProblemMethodNotAllowed,
		title: "Method not allowed", detail: "This path only accepts " + allow, allow: allow,
	}
}

// response ghi lại mã trạng thái đã trả, mẫu đường đã khớp và người gọi, cho log và metric.
type response struct {
	http.ResponseWriter
	status int
	route  string // mẫu trong bảng đường; "none" khi ServeMux tự trả lời, như chuyển hướng đường chưa chuẩn
	actor  string // rỗng khi chưa biết là ai
}

// Unwrap cho http.ResponseController tới được ResponseWriter thật, để luồng tiến độ đẩy dữ liệu đi và đặt hạn ghi.
func (w *response) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// WriteHeader ghi nhớ mã rồi chuyển tiếp. Gọi bởi ServeMux (chuyển hướng đường chưa chuẩn), reply, respond và luồng
// tiến độ.
func (w *response) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// ServeHTTP xử lý một yêu cầu: gắn request_id của server, giao cho bảng đường (nơi xác thực và kiểm quyền), rồi ghi
// một dòng log và một quan sát thời lượng.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Server tự sinh, bỏ giá trị client gửi: nếu không client chọn được mã trùng để làm rối vết.
	requestID := uuid.Must(uuid.NewV7()).String() // chỉ lỗi khi crypto/rand hỏng, mà khi đó Go đã dừng tiến trình
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	// Phản hồi mang chuỗi do kẻ tấn công đặt được (tên đăng nhập…): trình duyệt không được đoán kiểu.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Trang chỉ nạp được tệp của chính siem-go: chuỗi độc lọt vào trang cũng không chạy được (T-04). Không có script
	// hay style viết trong trang, không nhúng được vào khung của trang khác.
	w.Header().Set("Content-Security-Policy", contentSecurityPolicy)

	res := &response{ResponseWriter: w, status: http.StatusOK, route: "none"}
	switch {
	case !h.ownHost(r.Host):
		// Trang lạ trỏ DNS của nó về máy này thì Origin của nó khớp Host, nên phép kiểm dưới không thấy (T-49).
		detail := "Use localhost or a loopback address"
		if h.certCovers != nil {
			detail = "Use localhost, a loopback address, or a name or address that the server certificate carries"
		}
		h.reply(res, r, nil, &apiError{
			status: http.StatusMisdirectedRequest, kind: contract.ProblemWrongHost,
			title: "Wrong host", detail: detail,
		})
	case h.origins.Check(r) != nil:
		h.reply(res, r, nil, &apiError{
			status: http.StatusForbidden, kind: contract.ProblemForbidden,
			title: "Cross-site request refused", detail: "Send the request from a siem-go page or from a program",
		})
	default:
		h.mux.ServeHTTP(res, r)
	}
	elapsed := time.Since(start)
	if h.seconds != nil {
		h.seconds.With(prometheus.Labels{"code": strconv.Itoa(res.status), "route": res.route}).Observe(elapsed.Seconds())
	}
	h.log.InfoContext(r.Context(), "api request", logging.KeyRequestID, requestID,
		logging.KeyStatus, res.status, logging.KeyDuration, elapsed, logging.KeyAddr, r.RemoteAddr,
		logging.KeyRoute, res.route, logging.KeyActor, res.actor)
}

// contentSecurityPolicy đi trên mọi phản hồi.
const contentSecurityPolicy = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self'; " +
	"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// ownHost cho biết header Host, có hay không có cổng, có gọi đúng bản cài này không: localhost, *.localhost, một địa
// chỉ loopback, hay (khi cổng có TLS) một tên, địa chỉ mà chứng chỉ đang dùng mang. Danh sách lấy từ chứng chỉ chứ
// không từ cấu hình riêng, để hai thứ không bao giờ lệch nhau: tên nào trình duyệt vào được mà không báo lỗi thì cổng
// nhận (T-49).
func (h *Handler) ownHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() && ip.Zone() == "" {
		return true
	}
	return h.certCovers != nil && host != "" && h.certCovers(host)
}

// reply ghi phản hồi: thân JSON của 200, hay problem+json. Client đã đi thì không ghi gì và tính
// là 499.
func (h *Handler) reply(w *response, r *http.Request, body []byte, apiErr *apiError) {
	switch {
	case apiErr == nil:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body) //nolint:gosec // G705: encoding/json thoát ký tự HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
	case r.Context().Err() != nil:
		w.status = statusClientClosed
	default:
		requestID := w.Header().Get("X-Request-Id")
		h.logCause(r.Context(), h.log.With(logging.KeyRequestID, requestID), apiErr)
		writeProblem(w, r, requestID, apiErr)
	}
}

// respond như reply nhưng cho mã thành công khác 200; body rỗng thì không có thân.
func (h *Handler) respond(w http.ResponseWriter, r *http.Request, status int, body []byte, apiErr *apiError) {
	res := w.(*response)
	if apiErr != nil {
		h.reply(res, r, nil, apiErr)
		return
	}
	if len(body) > 0 {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // G705: encoding/json thoát ký tự HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
}

// logCause ghi nguyên nhân nội bộ của 5xx; client chỉ nhận request_id để đối chiếu. 503 không có nguyên nhân là một
// lời từ chối vì chạm trần, không phải kho chết.
func (h *Handler) logCause(ctx context.Context, log *slog.Logger, e *apiError) {
	if e.cause == nil {
		return
	}
	switch e.status {
	case http.StatusServiceUnavailable:
		log.WarnContext(ctx, "store unavailable", logging.KeyError, e.cause)
	case http.StatusInternalServerError:
		log.ErrorContext(ctx, "api request failed", logging.KeyError, e.cause)
	}
}

// listQuery là tham số đã kiểm của GET /v1/alerts.
type listQuery struct {
	status alert.Status // rỗng: mọi trạng thái
	limit  int
	after  alert.Position
}

// parseListQuery đọc status, limit, cursor. Tham số lạ hay lặp bị từ chối: viết sai "stauts=new" mà
// bị lờ đi thì người gọi tưởng đã lọc.
func (h *Handler) parseListQuery(r *http.Request) (listQuery, *apiError) {
	out := listQuery{limit: defaultLimit}
	// r.URL.Query bỏ âm thầm phần không phân tích được, nên một limit hay cursor viết hỏng sẽ
	// thành "không có". Phân tích lại để báo lỗi.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return out, badParameter("The query string is malformed")
	}
	for name, values := range q {
		if name != "status" && name != "limit" && name != "cursor" {
			return out, badParameter("Only status, limit and cursor are accepted")
		}
		if len(values) != 1 {
			return out, badParameter("Give each parameter once")
		}
	}
	if q.Has("status") {
		out.status = alert.Status(q.Get("status"))
		if !out.status.Valid() {
			return out, badParameter("status must be new, acknowledged or closed")
		}
	}
	if q.Has("limit") {
		if out.limit, err = strconv.Atoi(q.Get("limit")); err != nil || out.limit < 1 || out.limit > maxLimit {
			return out, badParameter("limit must be an integer from 1 to 500")
		}
	}
	if c := q.Get("cursor"); c != "" {
		if out.after, err = h.cursors.decode(c, out.status, time.Now()); err != nil {
			return out, &apiError{
				status: http.StatusBadRequest, kind: contract.ProblemInvalidCursor,
				title: "Invalid or expired cursor", detail: "Start again from the first page, without cursor",
			}
		}
	}
	return out, nil
}

// checkReady trả 503 khi kho chưa được kiểm lúc khởi động.
func (h *Handler) checkReady() *apiError {
	if h.ready != nil && !h.ready() {
		return unavailable(errNotReady)
	}
	return nil
}

// listAlerts là GET /v1/alerts: lấy một trang cảnh báo mà người gọi được xem và mã hoá JSON.
func (h *Handler) listAlerts(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	q, apiErr := h.parseListQuery(r)
	if apiErr != nil {
		return nil, apiErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	// Hỏi dư một dòng: có nó thì còn trang sau, không cần câu đếm riêng.
	alerts, err := h.alerts.List(ctx, by.Scope, q.status, q.after, q.limit+1)
	if err != nil {
		return nil, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	resp := alertsResponse{}
	if len(alerts) > q.limit {
		alerts = alerts[:q.limit]
		last := alerts[q.limit-1]
		if resp.NextCursor, err = h.cursors.encode(alert.Position{CreatedAt: last.CreatedAt, AlertID: last.ID}, q.status, time.Now()); err != nil {
			return nil, internalError(err)
		}
	}
	resp.Alerts = make([]alertJSON, len(alerts))
	for i, a := range alerts {
		resp.Alerts[i] = toJSON(a)
	}
	return encode(resp)
}

// encode mã hoá thân của một phản hồi 200.
func encode(v any) ([]byte, *apiError) {
	body, err := json.Marshal(v)
	if err != nil {
		return nil, internalError(fmt.Errorf("encode response: %w", err))
	}
	return body, nil
}

// alertID trả mã cảnh báo ở đường dẫn của một yêu cầu không nhận tham số. Mã không đúng 64 ký tự
// hex thường là 404 ngay: không có cảnh báo nào như thế, và PostgreSQL trả lỗi chứ không trả "không
// có" cho một mã chứa NUL.
func (h *Handler) alertID(r *http.Request) (string, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return "", apiErr
	}
	id := r.PathValue("id")
	if !alertIDRe.MatchString(id) {
		return "", notFound()
	}
	if r.URL.RawQuery != "" {
		return "", badParameter("This path takes no parameters")
	}
	return id, nil
}

// action chạy một thao tác trên một cảnh báo trong hạn queryTimeout và đổi lỗi của kho thành phản
// hồi.
func (h *Handler) action(r *http.Request, run func(context.Context) (alert.Alert, error)) (alert.Alert, *apiError) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	a, err := run(ctx)
	switch {
	case errors.Is(err, alert.ErrNotFound):
		h.storeUp(true)
		return a, notFound()
	case errors.Is(err, alert.ErrClosed):
		h.storeUp(true)
		return a, &apiError{
			status: http.StatusConflict, kind: contract.ProblemConflict,
			title: "The alert is already closed", detail: "Read it again to see the verdict and note it was closed with",
		}
	case errors.Is(err, alert.ErrNewSources):
		h.storeUp(true)
		return a, &apiError{
			status: http.StatusConflict, kind: contract.ProblemConflict,
			title: "The alert gained a source", detail: "Read it again, then close it with the sources you have seen",
		}
	case errors.Is(err, pgdb.ErrCommitUnknown):
		// Có thể đã ghi. Gửi lại an toàn: cùng thao tác thì không đổi gì thêm và không có dòng kiểm toán thứ hai.
		return a, unavailable(err)
	case err != nil:
		return a, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	return a, nil
}

// caller gói người gọi cùng địa chỉ và mã yêu cầu của server, cho kiểm toán.
func caller(r *http.Request, who auth.Principal, requestID string) Caller {
	c := Caller{Principal: who, RequestID: requestID}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		c.ClientIP = ap.Addr()
	}
	return c
}

// getAlert là GET /v1/alerts/{id}: cảnh báo cùng câu luật và lý do nó kêu.
func (h *Handler) getAlert(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) { return h.alerts.Get(ctx, by.Scope, id) })
	if apiErr != nil {
		return nil, apiErr
	}
	return encode(alertDetailJSON{alertJSON: toJSON(a), RuleQuery: a.RuleQuery, Reason: a.Reason()})
}

// ackAlert là POST /v1/alerts/{id}/ack. Thân bị bỏ qua.
func (h *Handler) ackAlert(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) {
		return h.triage.Acknowledge(ctx, by, id)
	})
	if apiErr != nil {
		return nil, apiErr
	}
	return encode(toJSON(a))
}

// closeAlert là POST /v1/alerts/{id}/close với thân {"verdict":…,"note":…,"sources":[…]}. sources tuỳ chọn: các nguồn
// người gọi đã thấy; cảnh báo đã thêm nguồn ngoài đó thì 409 (ADR-0047).
func (h *Handler) closeAlert(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	body, apiErr := parseCloseBody(r.Body)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) {
		return h.triage.CloseAlert(ctx, by, id, body.Verdict, body.Note, body.Sources)
	})
	if apiErr != nil {
		return nil, apiErr
	}
	return encode(toJSON(a))
}

// closeRequest là thân của POST close.
type closeRequest struct {
	Verdict alert.Verdict `json:"verdict"`
	Note    string        `json:"note"`
	Sources []string      `json:"sources"` // nil khi không gửi: không so nguồn
}

// parseCloseBody đọc đúng một đối tượng JSON, không trường lạ, không quá maxCloseBody byte. Lỗi giải
// mã không đi vào phản hồi hay log: nó trích lại chữ của người gửi.
func parseCloseBody(body io.ReadCloser) (closeRequest, *apiError) {
	var out closeRequest
	dec := json.NewDecoder(http.MaxBytesReader(nil, body, maxCloseBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, badParameter(`The body must be JSON {"verdict":…,"note":…,"sources":[…]}, at most 8 KiB`)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return out, badParameter("The body must hold exactly one JSON object, at most 8 KiB")
	}
	if err := CheckClose(out.Verdict, out.Note); err != nil {
		return out, badParameter(err.Error())
	}
	return out, nil
}

// storeError đổi lỗi của kho thành phản hồi: kho không tới được là 503, còn lại (thiếu bảng, câu
// sai) là 500. requestCtx là ctx của yêu cầu: client bỏ đi thì lỗi là của client, không báo kho chết.
func (h *Handler) storeError(requestCtx context.Context, err error) *apiError {
	if errclass.Of(err) != errclass.Transient {
		return internalError(err)
	}
	if requestCtx.Err() == nil {
		h.storeUp(false)
	}
	return unavailable(err)
}

// writeProblem ghi thân lỗi RFC 9457 cùng các header mà mã trạng thái đó đòi.
func writeProblem(w http.ResponseWriter, r *http.Request, requestID string, e *apiError) {
	switch e.status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", "Bearer")
	case http.StatusMethodNotAllowed:
		w.Header().Set("Allow", e.allow)
	case http.StatusServiceUnavailable:
		w.Header().Set("Retry-After", retryAfter)
	case http.StatusTooManyRequests:
		w.Header().Set("Retry-After", e.retryAfter)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(struct { // lỗi ghi nghĩa là client đã đi
		Type      string `json:"type"`
		Title     string `json:"title"`
		Status    int    `json:"status"`
		Detail    string `json:"detail,omitempty"`
		Instance  string `json:"instance"`
		RequestID string `json:"request_id"`
		Position  *int   `json:"position,omitempty"`
		Hint      string `json:"hint,omitempty"`
		State     string `json:"state,omitempty"`
		// Errors là từng chỗ sai của tệp luật.
		Errors []FieldProblem `json:"errors,omitempty"`
	}{e.kind, e.title, e.status, e.detail, r.URL.Path, requestID, e.position, e.hint, e.state, e.fields})
}

// alertsResponse, alertJSON và entityJSON là hợp đồng với client (testdata/alerts.golden.json):
// thêm trường được, đổi hay bỏ trường thì sang /v2. Tách khỏi alert.Alert để đổi tên trong mã không
// đổi JSON.
type alertsResponse struct {
	Alerts     []alertJSON `json:"alerts"`
	NextCursor string      `json:"next_cursor"`
}

type alertJSON struct {
	AlertID     string `json:"alert_id"`
	RuleID      string `json:"rule_id"`
	RuleVersion int32  `json:"rule_version"`
	RuleName    string `json:"rule_name"`
	// RuleAuthor, RuleReference ghi công tác giả của luật lúc cảnh báo được tạo (ADR-0058); rỗng ở luật không khai và ở
	// cảnh báo có từ trước.
	RuleAuthor      string         `json:"rule_author"`
	RuleReference   string         `json:"rule_reference"`
	Severity        string         `json:"severity"`
	Status          alert.Status   `json:"status"`
	Verdict         *alert.Verdict `json:"verdict"` // null khi chưa đóng
	Note            string         `json:"note"`
	Entity          []entityJSON   `json:"entity"`
	EntityTruncated bool           `json:"entity_truncated"`
	WindowStart     string         `json:"window_start"`
	WindowEnd       string         `json:"window_end"`
	EventCount      int64          `json:"event_count"`
	CountIncomplete bool           `json:"count_incomplete"`
	// RunKind là đường đã tạo cảnh báo: "live" hay "backmatch" (phát hiện muộn, ADR-0062). Luôn có mặt, để máy đọc không
	// phải đoán nghĩa của một trường vắng.
	RunKind        alert.RunKind `json:"run_kind"`
	FirstEventTime string        `json:"first_event_time"`
	LastEventTime  string        `json:"last_event_time"`
	SourceIDs      []string      `json:"source_ids"`
	CreatedAt      string        `json:"created_at"`
	UpdatedAt      string        `json:"updated_at"`
	AcknowledgedAt *string       `json:"acknowledged_at"` // null khi chưa nhận
	ClosedAt       *string       `json:"closed_at"`       // null khi chưa đóng
}

// alertDetailJSON là thân của GET /v1/alerts/{id}: mọi trường của danh sách, thêm câu luật và lý
// do.
type alertDetailJSON struct {
	alertJSON
	RuleQuery string `json:"rule_query"`
	Reason    string `json:"reason"`
}

type entityJSON struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// toJSON đổi một cảnh báo thành đối tượng JSON; thời điểm ở UTC, slice nil thành rỗng.
func toJSON(a alert.Alert) alertJSON {
	at := func(v time.Time) string { return v.UTC().Format(timeFormat) }
	optional := func(v time.Time) *string {
		if v.IsZero() {
			return nil
		}
		s := at(v)
		return &s
	}
	entity := make([]entityJSON, len(a.Entity))
	for i, e := range a.Entity {
		entity[i] = entityJSON{Field: e.Name, Value: e.Value}
	}
	var verdict *alert.Verdict
	if a.Verdict != "" {
		verdict = &a.Verdict
	}
	return alertJSON{
		AlertID: a.ID, RuleID: a.RuleID, RuleVersion: a.RuleVersion, RuleName: a.RuleName,
		RuleAuthor: a.RuleAuthor, RuleReference: a.RuleReference,
		Severity: a.Severity.String(), Status: a.Status, Verdict: verdict, Note: a.Note,
		Entity: entity, EntityTruncated: a.EntityTruncated,
		WindowStart: at(a.WindowStart), WindowEnd: at(a.WindowEnd),
		EventCount: a.EventCount, CountIncomplete: a.CountIncomplete, RunKind: a.RunKind, FirstEventTime: at(a.FirstEventTime), LastEventTime: at(a.LastEventTime),
		// append vào slice rỗng: nil thành [] chứ không thành null.
		SourceIDs: append([]string{}, a.SourceIDs...),
		CreatedAt: at(a.CreatedAt), UpdatedAt: at(a.UpdatedAt),
		AcknowledgedAt: optional(a.AcknowledgedAt), ClosedAt: optional(a.ClosedAt),
	}
}
