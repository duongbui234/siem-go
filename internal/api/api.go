// Package api là target api: phục vụ REST của siem-go (LLD 04 mục 3.5). Hiện có danh sách, chi tiết,
// nhận và đóng cảnh báo dưới /v1/alerts, với một token tĩnh (TD-04, T-25); cả database là của một
// bản cài (ADR-0036) nên token đúng thì đọc và đóng được mọi cảnh báo.
//
// Đây là biên tin cậy B2: mọi yêu cầu qua xác thực trước khi biết đường dẫn hay tham số có đúng
// không.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	defaultLimit = 50
	maxLimit     = 500
	// maxCloseBody và maxNote là trần của POST close (LLD 04 mục 5).
	maxCloseBody = 8 << 10
	maxNote      = 4 << 10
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

// Alerts là phần của kho mà API cần. Interface để test chứng minh yêu cầu bị từ chối không chạm kho.
type Alerts interface {
	// List trả tối đa limit cảnh báo có trạng thái status (rỗng: mọi trạng thái) đứng sau after,
	// mới tạo trước.
	List(ctx context.Context, status alert.Status, after alert.Position, limit int) ([]alert.Alert, error)
	// Get trả cảnh báo mã id, hay alert.ErrNotFound.
	Get(ctx context.Context, id string) (alert.Alert, error)
	// Acknowledge nhận cảnh báo và trả nó; đã đóng là alert.ErrClosed.
	Acknowledge(ctx context.Context, id string) (alert.Alert, error)
	// CloseAlert đóng cảnh báo và trả nó; đã đóng khác đi là alert.ErrClosed.
	CloseAlert(ctx context.Context, id string, v alert.Verdict, note string) (alert.Alert, error)
}

// HandlerConfig là phụ thuộc của Handler.
type HandlerConfig struct {
	// Token là token tĩnh, tối thiểu 32 ký tự và chỉ gồm ký tự của token68 (RFC 9110 mục 11.2).
	Token logging.Secret
	// Alerts là kho cảnh báo.
	Alerts Alerts
	Log    *slog.Logger
	// Seconds nhận thời lượng mỗi yêu cầu theo nhãn code; nil thì không đo.
	Seconds prometheus.ObserverVec
	// CursorKey ký con trỏ phân trang; rỗng thì sinh ngẫu nhiên, con trỏ chết cùng tiến trình.
	CursorKey []byte
	// Ready báo kho đã được kiểm (đúng bản cài, đủ bảng). false thì mọi yêu cầu đã xác thực nhận
	// 503. nil: luôn sẵn. Gọi từ goroutine của yêu cầu.
	Ready func() bool
	// StoreUp nhận kết quả của mỗi lần đọc kho: true khi đọc được, false khi kho không tới được.
	// nil thì không báo. Gọi từ goroutine của yêu cầu.
	StoreUp func(up bool)
}

// token68 không gồm khoảng trắng hay xuống dòng: token dán kèm "\n" vào biến môi trường sẽ không
// bao giờ khớp header, nên báo lúc khởi động thay vì để mọi yêu cầu 401 không rõ lý do.
var token68 = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{32,}=*$`)

// alertIDRe là dạng của mã cảnh báo: SHA-256 viết hex thường.
var alertIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Handler là http.Handler của cổng REST. An toàn khi dùng đồng thời.
type Handler struct {
	tokenSum [sha256.Size]byte // SHA-256 của token cấu hình; không giữ token dạng rõ
	alerts   Alerts
	log      *slog.Logger
	seconds  prometheus.ObserverVec
	cursors  cursorCodec
	ready    func() bool // nil: luôn sẵn
	storeUp  func(bool)  // không nil
	mux      *http.ServeMux
}

var errUnauthenticated = errors.New("no valid bearer token")

// errNotReady là nguyên nhân của 503 khi kho chưa được kiểm; chỉ đi vào log.
var errNotReady = errors.New("the alert store has not been checked yet")

// unavailable là phản hồi khi không đọc được kho: client thử lại sau.
func unavailable(cause error) *apiError {
	return &apiError{
		status: http.StatusServiceUnavailable, kind: contract.ProblemUnavailable,
		title: "Tạm thời không đọc được cảnh báo", detail: "Thử lại sau", cause: cause,
	}
}

// badParameter là phản hồi 400 cho một tham số sai; detail nói người gọi phải sửa gì.
func badParameter(detail string) *apiError {
	return &apiError{
		status: http.StatusBadRequest, kind: contract.ProblemInvalidParameter,
		title: "Tham số không hợp lệ", detail: detail,
	}
}

// internalError là phản hồi 500; cause chỉ đi vào log.
func internalError(cause error) *apiError {
	return &apiError{
		status: http.StatusInternalServerError, kind: contract.ProblemInternal,
		title: "Lỗi nội bộ", detail: "Báo người vận hành kèm request_id", cause: cause,
	}
}

// NewHandler kiểm cấu hình và tạo handler của cổng REST. Token sai dạng thì lỗi ngay lúc khởi động
// thay vì để mọi yêu cầu 401.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if !token68.MatchString(cfg.Token.Reveal()) {
		return nil, errors.New("api.token: want at least 32 characters of A-Z a-z 0-9 . _ ~ + / -")
	}
	h := &Handler{
		tokenSum: sha256.Sum256([]byte(cfg.Token.Reveal())),
		alerts:   cfg.Alerts,
		log:      cfg.Log,
		seconds:  cfg.Seconds,
		cursors:  cursorCodec{key: cfg.CursorKey},
		ready:    cfg.Ready,
		storeUp:  cfg.StoreUp,
	}
	if h.storeUp == nil {
		h.storeUp = func(bool) {}
	}
	if len(h.cursors.key) == 0 {
		h.cursors.key = make([]byte, sha256.Size)
		if _, err := rand.Read(h.cursors.key); err != nil {
			return nil, fmt.Errorf("generate cursor key: %w", err)
		}
	}
	h.mux = h.routes()
	return h, nil
}

// routes là bảng đường của REST. Mỗi đường có thêm một mẫu không kèm phương thức để phương thức lạ
// ra 405 dạng problem+json thay vì chữ trần của ServeMux; mẫu "/" bắt mọi đường còn lại. ServeMux
// chọn mẫu cụ thể nhất, nên mẫu có phương thức thắng mẫu không có.
func (h *Handler) routes() *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range []struct {
		method, path string
		serve        endpoint
	}{
		{http.MethodGet, "/v1/alerts", h.listAlerts},
		{http.MethodGet, "/v1/alerts/{id}", h.getAlert},
		{http.MethodPost, "/v1/alerts/{id}/ack", h.ackAlert},
		{http.MethodPost, "/v1/alerts/{id}/close", h.closeAlert},
	} {
		mux.Handle(r.method+" "+r.path, h.adapt(r.serve))
		allow := r.method
		if allow == http.MethodGet {
			allow = "GET, HEAD" // ServeMux phục vụ HEAD bằng mẫu GET
		}
		mux.Handle(r.path, h.adapt(methodNotAllowed(allow)))
	}
	mux.Handle("/", h.adapt(func(*http.Request) ([]byte, *apiError) { return nil, notFound() }))
	return mux
}

// endpoint là thân của một đường: trả JSON của phản hồi 200, hay lỗi.
type endpoint func(*http.Request) ([]byte, *apiError)

// adapt biến một endpoint thành http.Handler cho ServeMux. w luôn là *response do ServeHTTP đưa
// vào: ServeMux chuyển nguyên w, không bọc.
func (h *Handler) adapt(serve endpoint) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, apiErr := serve(r)
		h.reply(w.(*response), r, body, apiErr)
	})
}

// Check đọc thử một cảnh báo, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động chứ không ở yêu
// cầu đầu tiên.
func (h *Handler) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	_, err := h.alerts.List(ctx, "", alert.Position{}, 1)
	return err
}

// apiError là phản hồi lỗi: phần client thấy, và cause chỉ đi vào log.
type apiError struct {
	status int
	kind   string // contract.Problem…
	title  string
	detail string
	allow  string // phương thức đúng, cho header Allow của 405
	cause  error
}

// notFound là phản hồi cho một đường hay một cảnh báo không có.
func notFound() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "Không có đường dẫn hay cảnh báo này"}
}

// methodNotAllowed là endpoint của một đường khi phương thức không phải allow.
func methodNotAllowed(allow string) endpoint {
	return func(*http.Request) ([]byte, *apiError) {
		return nil, &apiError{
			status: http.StatusMethodNotAllowed, kind: contract.ProblemMethodNotAllowed,
			title: "Phương thức không được hỗ trợ", detail: "Đường dẫn này chỉ nhận " + allow, allow: allow,
		}
	}
}

// response ghi lại mã trạng thái đã trả, cho log và metric.
type response struct {
	http.ResponseWriter
	status int
}

// WriteHeader ghi nhớ mã rồi chuyển tiếp. Chỉ ServeMux (chuyển hướng đường chưa chuẩn) và reply gọi.
func (w *response) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

// ServeHTTP xử lý một yêu cầu: gắn request_id của server, xác thực, giao cho bảng đường, rồi ghi
// một dòng log và một quan sát thời lượng. Xác thực đứng trước bảng đường, nên người chưa có token
// không biết đường nào có thật.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Server tự sinh, bỏ giá trị client gửi: nếu không client chọn được mã trùng để làm rối vết.
	requestID := uuid.Must(uuid.NewV7()).String() // chỉ lỗi khi crypto/rand hỏng, mà khi đó Go đã dừng tiến trình
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	// Phản hồi mang chuỗi do kẻ tấn công đặt được (tên đăng nhập…): trình duyệt không được đoán kiểu.
	w.Header().Set("X-Content-Type-Options", "nosniff")

	res := &response{ResponseWriter: w, status: http.StatusOK}
	if err := h.authenticate(r); err != nil {
		h.reply(res, r, nil, &apiError{
			status: http.StatusUnauthorized, kind: contract.ProblemUnauthenticated,
			title: "Chưa xác thực", detail: "Cần header Authorization: Bearer với token hợp lệ",
		})
	} else {
		h.mux.ServeHTTP(res, r)
	}
	elapsed := time.Since(start)
	if h.seconds != nil {
		h.seconds.With(prometheus.Labels{"code": strconv.Itoa(res.status)}).Observe(elapsed.Seconds())
	}
	h.log.InfoContext(r.Context(), "api request", logging.KeyRequestID, requestID,
		logging.KeyStatus, res.status, logging.KeyDuration, elapsed, logging.KeyAddr, r.RemoteAddr)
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

// logCause ghi nguyên nhân nội bộ của 5xx; client chỉ nhận request_id để đối chiếu.
func (h *Handler) logCause(ctx context.Context, log *slog.Logger, e *apiError) {
	switch e.status {
	case http.StatusServiceUnavailable:
		log.WarnContext(ctx, "alert store unavailable", logging.KeyError, e.cause)
	case http.StatusInternalServerError:
		log.ErrorContext(ctx, "api request failed", logging.KeyError, e.cause)
	}
}

// authenticate trả nil khi yêu cầu mang đúng token. Hai header Authorization bị từ chối: proxy phía
// trước và siem-go có thể chọn hai header khác nhau. So băm của token trong thời gian không đổi, để
// thời gian trả lời không cho biết token đoán đúng tới đâu (T-25).
func (h *Handler) authenticate(r *http.Request) error {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return errUnauthenticated
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	sum := sha256.Sum256([]byte(token))
	if !strings.EqualFold(scheme, "Bearer") || subtle.ConstantTimeCompare(sum[:], h.tokenSum[:]) != 1 {
		return errUnauthenticated
	}
	return nil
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
		return out, badParameter("Chuỗi truy vấn không đúng dạng")
	}
	for name, values := range q {
		if name != "status" && name != "limit" && name != "cursor" {
			return out, badParameter("Chỉ nhận status, limit, cursor")
		}
		if len(values) != 1 {
			return out, badParameter("Mỗi tham số chỉ được cho một lần")
		}
	}
	if q.Has("status") {
		out.status = alert.Status(q.Get("status"))
		if !out.status.Valid() {
			return out, badParameter("status phải là new, acknowledged hoặc closed")
		}
	}
	if q.Has("limit") {
		if out.limit, err = strconv.Atoi(q.Get("limit")); err != nil || out.limit < 1 || out.limit > maxLimit {
			return out, badParameter("limit phải là số nguyên từ 1 tới 500")
		}
	}
	if c := q.Get("cursor"); c != "" {
		if out.after, err = h.cursors.decode(c, out.status, time.Now()); err != nil {
			return out, &apiError{
				status: http.StatusBadRequest, kind: contract.ProblemInvalidCursor,
				title: "Con trỏ không hợp lệ hoặc đã hết hạn", detail: "Đọc lại từ trang đầu, không kèm cursor",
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

// listAlerts là GET /v1/alerts: lấy một trang cảnh báo và mã hoá JSON.
func (h *Handler) listAlerts(r *http.Request) ([]byte, *apiError) {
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
	alerts, err := h.alerts.List(ctx, q.status, q.after, q.limit+1)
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
		return "", badParameter("Đường dẫn này không nhận tham số")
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
			title: "Cảnh báo đã đóng", detail: "Đọc lại cảnh báo để xem nó đã được đóng với verdict và note nào",
		}
	case err != nil:
		return a, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	return a, nil
}

// getAlert là GET /v1/alerts/{id}: cảnh báo cùng câu luật và lý do nó kêu.
func (h *Handler) getAlert(r *http.Request) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) { return h.alerts.Get(ctx, id) })
	if apiErr != nil {
		return nil, apiErr
	}
	return encode(alertDetailJSON{alertJSON: toJSON(a), RuleQuery: a.RuleQuery, Reason: a.Reason()})
}

// ackAlert là POST /v1/alerts/{id}/ack. Thân bị bỏ qua.
func (h *Handler) ackAlert(r *http.Request) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) { return h.alerts.Acknowledge(ctx, id) })
	if apiErr != nil {
		return nil, apiErr
	}
	return encode(toJSON(a))
}

// closeAlert là POST /v1/alerts/{id}/close với thân {"verdict":…,"note":…}.
func (h *Handler) closeAlert(r *http.Request) ([]byte, *apiError) {
	id, apiErr := h.alertID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	body, apiErr := parseCloseBody(r.Body)
	if apiErr != nil {
		return nil, apiErr
	}
	a, apiErr := h.action(r, func(ctx context.Context) (alert.Alert, error) {
		return h.alerts.CloseAlert(ctx, id, body.Verdict, body.Note)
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
}

// parseCloseBody đọc đúng một đối tượng JSON, không trường lạ, không quá maxCloseBody byte. Lỗi giải
// mã không đi vào phản hồi hay log: nó trích lại chữ của người gửi.
func parseCloseBody(body io.ReadCloser) (closeRequest, *apiError) {
	var out closeRequest
	dec := json.NewDecoder(http.MaxBytesReader(nil, body, maxCloseBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return out, badParameter(`Thân phải là JSON {"verdict":…,"note":…}, tối đa 8 KiB`)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return out, badParameter("Thân chỉ được chứa một đối tượng JSON, tối đa 8 KiB")
	}
	switch {
	case !out.Verdict.Valid():
		return out, badParameter("verdict phải là true_positive, false_positive hoặc benign")
	case len(out.Note) > maxNote:
		return out, badParameter("note tối đa 4096 byte")
	case strings.ContainsRune(out.Note, 0):
		return out, badParameter("note không được chứa ký tự NUL")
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
	}{e.kind, e.title, e.status, e.detail, r.URL.Path, requestID})
}

// alertsResponse, alertJSON và entityJSON là hợp đồng với client (testdata/alerts.golden.json):
// thêm trường được, đổi hay bỏ trường thì sang /v2. Tách khỏi alert.Alert để đổi tên trong mã không
// đổi JSON.
type alertsResponse struct {
	Alerts     []alertJSON `json:"alerts"`
	NextCursor string      `json:"next_cursor"`
}

type alertJSON struct {
	AlertID         string         `json:"alert_id"`
	RuleID          string         `json:"rule_id"`
	RuleVersion     int32          `json:"rule_version"`
	RuleName        string         `json:"rule_name"`
	Severity        string         `json:"severity"`
	Status          alert.Status   `json:"status"`
	Verdict         *alert.Verdict `json:"verdict"` // null khi chưa đóng
	Note            string         `json:"note"`
	Entity          []entityJSON   `json:"entity"`
	EntityTruncated bool           `json:"entity_truncated"`
	WindowStart     string         `json:"window_start"`
	WindowEnd       string         `json:"window_end"`
	EventCount      int64          `json:"event_count"`
	FirstEventTime  string         `json:"first_event_time"`
	LastEventTime   string         `json:"last_event_time"`
	SourceIDs       []string       `json:"source_ids"`
	CreatedAt       string         `json:"created_at"`
	UpdatedAt       string         `json:"updated_at"`
	AcknowledgedAt  *string        `json:"acknowledged_at"` // null khi chưa nhận
	ClosedAt        *string        `json:"closed_at"`       // null khi chưa đóng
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
		Severity: a.Severity.String(), Status: a.Status, Verdict: verdict, Note: a.Note,
		Entity: entity, EntityTruncated: a.EntityTruncated,
		WindowStart: at(a.WindowStart), WindowEnd: at(a.WindowEnd),
		EventCount: a.EventCount, FirstEventTime: at(a.FirstEventTime), LastEventTime: at(a.LastEventTime),
		// append vào slice rỗng: nil thành [] chứ không thành null.
		SourceIDs: append([]string{}, a.SourceIDs...),
		CreatedAt: at(a.CreatedAt), UpdatedAt: at(a.UpdatedAt),
		AcknowledgedAt: optional(a.AcknowledgedAt), ClosedAt: optional(a.ClosedAt),
	}
}
