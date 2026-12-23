// Package api phục vụ REST của Alert & Case. Hiện chỉ có GET /v1/alerts với một token tĩnh
// (TD-04, T-25); cả database là của một tổ chức (ADR-0036) nên token đúng thì đọc được mọi cảnh báo.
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
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alertcase/store"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	alertsPath   = "/v1/alerts"
	defaultLimit = 50
	maxLimit     = 500
	// queryTimeout là hạn một lần đọc PostgreSQL, gồm cả chờ kết nối trong pool.
	queryTimeout = 5 * time.Second
	// statusClientClosed chỉ có trong log và metric (quy ước của nginx): client đã đi trước khi
	// có phản hồi. Không gộp vào 5xx, để biểu đồ lỗi chỉ đếm lỗi của siem-go.
	statusClientClosed = 499
	timeFormat         = "2006-01-02T15:04:05.000Z"
)

// Alerts là phần của kho mà API cần. Interface để test chứng minh yêu cầu bị từ chối không chạm kho.
type Alerts interface {
	// List trả tối đa limit cảnh báo đứng sau after, mới nhất trước.
	List(ctx context.Context, after store.Position, limit int) ([]store.Alert, error)
}

// Config là phụ thuộc của Handler.
type Config struct {
	// Token là token tĩnh, tối thiểu 32 ký tự và chỉ gồm ký tự của token68 (RFC 9110 mục 11.2).
	Token logging.Secret
	// Alerts là kho cảnh báo.
	Alerts Alerts
	Log    *slog.Logger
	// Seconds nhận thời lượng mỗi yêu cầu theo nhãn code; nil thì không đo.
	Seconds prometheus.ObserverVec
	// CursorKey ký con trỏ phân trang; rỗng thì sinh ngẫu nhiên, con trỏ chết cùng tiến trình
	// (06-7 việc mở 4).
	CursorKey []byte
	// Ready báo kho đã được kiểm (đúng bản cài, đủ bảng). false thì mọi yêu cầu đã xác thực nhận
	// 503. nil: luôn sẵn. Gọi từ goroutine của yêu cầu.
	Ready func() bool
}

// token68 không gồm khoảng trắng hay xuống dòng: token dán kèm "\n" vào biến môi trường sẽ không
// bao giờ khớp header, nên báo lúc khởi động thay vì để mọi yêu cầu 401 không rõ lý do.
var token68 = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{32,}=*$`)

// Handler là http.Handler của cổng REST. An toàn khi dùng đồng thời.
type Handler struct {
	tokenSum [sha256.Size]byte // SHA-256 của token cấu hình; không giữ token dạng rõ
	alerts   Alerts
	log      *slog.Logger
	seconds  prometheus.ObserverVec
	cursors  cursorCodec
	ready    func() bool // nil: luôn sẵn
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

// New kiểm cấu hình và tạo handler của cổng REST. Token sai dạng thì lỗi ngay lúc khởi động thay vì
// để mọi yêu cầu 401.
func New(cfg Config) (*Handler, error) {
	if !token68.MatchString(cfg.Token.Reveal()) {
		return nil, errors.New("alertcase.api_token: want at least 32 characters of A-Z a-z 0-9 . _ ~ + / -")
	}
	h := &Handler{
		tokenSum: sha256.Sum256([]byte(cfg.Token.Reveal())),
		alerts:   cfg.Alerts,
		log:      cfg.Log,
		seconds:  cfg.Seconds,
		cursors:  cursorCodec{key: cfg.CursorKey},
		ready:    cfg.Ready,
	}
	if len(h.cursors.key) == 0 {
		h.cursors.key = make([]byte, sha256.Size)
		if _, err := rand.Read(h.cursors.key); err != nil {
			return nil, fmt.Errorf("generate cursor key: %w", err)
		}
	}
	return h, nil
}

// Check đọc thử một cảnh báo, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động chứ không ở yêu
// cầu đầu tiên.
func (h *Handler) Check(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	_, err := h.alerts.List(ctx, store.Position{}, 1)
	return err
}

// apiError là phản hồi lỗi: phần client thấy, và cause chỉ đi vào log.
type apiError struct {
	status int
	kind   string // contract.Problem…
	title  string
	detail string
	cause  error
}

// ServeHTTP xử lý một yêu cầu: gắn request_id của server, xác thực, trả dữ liệu hay
// problem+json, rồi ghi một dòng log và một quan sát thời lượng.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Server tự sinh, bỏ giá trị client gửi: nếu không client chọn được mã trùng để làm rối vết.
	requestID := uuid.Must(uuid.NewV7()).String() // chỉ lỗi khi crypto/rand hỏng, mà khi đó Go đã dừng tiến trình
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	// Phản hồi mang chuỗi do kẻ tấn công đặt được (tên đăng nhập…): trình duyệt không được đoán kiểu.
	w.Header().Set("X-Content-Type-Options", "nosniff")

	log := h.log.With(logging.KeyRequestID, requestID)
	body, apiErr := h.handle(r)
	status := http.StatusOK
	switch {
	case apiErr == nil:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body) //nolint:gosec // G705: encoding/json thoát ký tự HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
	case r.Context().Err() != nil:
		status = statusClientClosed
	default:
		status = apiErr.status
		h.logCause(r.Context(), log, apiErr)
		writeProblem(w, r, requestID, apiErr)
	}
	elapsed := time.Since(start)
	if h.seconds != nil {
		h.seconds.With(prometheus.Labels{"code": strconv.Itoa(status)}).Observe(elapsed.Seconds())
	}
	log.InfoContext(r.Context(), "api request",
		logging.KeyStatus, status, logging.KeyDuration, elapsed, logging.KeyAddr, r.RemoteAddr)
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

// handle xác thực rồi mới xét đường dẫn, phương thức và tham số.
func (h *Handler) handle(r *http.Request) ([]byte, *apiError) {
	if err := h.authenticate(r); err != nil {
		return nil, &apiError{
			status: http.StatusUnauthorized, kind: contract.ProblemUnauthenticated,
			title: "Chưa xác thực", detail: "Cần header Authorization: Bearer với token hợp lệ",
		}
	}
	if r.URL.Path != alertsPath {
		return nil, &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "Không có đường dẫn này"}
	}
	if r.Method != http.MethodGet {
		return nil, &apiError{
			status: http.StatusMethodNotAllowed, kind: contract.ProblemMethodNotAllowed,
			title: "Phương thức không được hỗ trợ", detail: "Đường dẫn này chỉ nhận GET",
		}
	}
	if h.ready != nil && !h.ready() {
		return nil, unavailable(errNotReady)
	}
	return h.listAlerts(r)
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

// listAlerts đọc limit và cursor, lấy một trang cảnh báo và mã hoá JSON.
func (h *Handler) listAlerts(r *http.Request) ([]byte, *apiError) {
	// r.URL.Query bỏ âm thầm phần không phân tích được, nên một limit hay cursor viết hỏng sẽ
	// thành "không có". Phân tích lại để báo lỗi.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidParameter,
			title: "Tham số không hợp lệ", detail: "Chuỗi truy vấn không đúng dạng",
		}
	}
	limit := defaultLimit
	if q.Has("limit") {
		if limit, err = strconv.Atoi(q.Get("limit")); err != nil || limit < 1 || limit > maxLimit {
			return nil, &apiError{
				status: http.StatusBadRequest, kind: contract.ProblemInvalidParameter,
				title: "Tham số không hợp lệ", detail: "limit phải là số nguyên từ 1 tới 500",
			}
		}
	}
	var after store.Position
	if c := q.Get("cursor"); c != "" {
		if after, err = h.cursors.decode(c, time.Now()); err != nil {
			return nil, &apiError{
				status: http.StatusBadRequest, kind: contract.ProblemInvalidCursor,
				title: "Con trỏ không hợp lệ hoặc đã hết hạn", detail: "Đọc lại từ trang đầu, không kèm cursor",
			}
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	// Hỏi dư một dòng: có nó thì còn trang sau, không cần câu đếm riêng.
	alerts, err := h.alerts.List(ctx, after, limit+1)
	if err != nil {
		if errclass.Of(err) == errclass.Transient {
			return nil, unavailable(err)
		}
		return nil, internalError(err)
	}
	resp := alertsResponse{}
	if len(alerts) > limit {
		alerts = alerts[:limit]
		last := alerts[limit-1]
		if resp.NextCursor, err = h.cursors.encode(store.Position{CreatedAt: last.CreatedAt, AlertID: last.AlertID}, time.Now()); err != nil {
			return nil, internalError(err)
		}
	}
	resp.Alerts = make([]alertJSON, len(alerts))
	for i, a := range alerts {
		resp.Alerts[i] = toJSON(a)
	}
	body, err := json.Marshal(resp)
	if err != nil {
		return nil, internalError(fmt.Errorf("encode alerts: %w", err))
	}
	return body, nil
}

func internalError(cause error) *apiError {
	return &apiError{
		status: http.StatusInternalServerError, kind: contract.ProblemInternal,
		title: "Lỗi nội bộ", detail: "Báo người vận hành kèm request_id", cause: cause,
	}
}

func writeProblem(w http.ResponseWriter, r *http.Request, requestID string, e *apiError) {
	switch e.status {
	case http.StatusUnauthorized:
		w.Header().Set("WWW-Authenticate", "Bearer")
	case http.StatusMethodNotAllowed:
		w.Header().Set("Allow", http.MethodGet)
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

// alertsResponse và alertJSON là hợp đồng với client: thêm trường được, đổi hay bỏ trường thì sang
// /v2. Tách khỏi store.Alert để đổi tên trong mã không đổi JSON.
type alertsResponse struct {
	Alerts     []alertJSON `json:"alerts"`
	NextCursor string      `json:"next_cursor"`
}

type alertJSON struct {
	AlertID         string            `json:"alert_id"`
	RuleID          string            `json:"rule_id"`
	RuleVersion     int32             `json:"rule_version"`
	RuleName        string            `json:"rule_name"`
	Origin          string            `json:"origin"`
	OriginRef       string            `json:"origin_ref"`
	Severity        string            `json:"severity"`
	RiskScore       int16             `json:"risk_score"`
	EntityKey       string            `json:"entity_key"`
	WindowStart     string            `json:"window_start"`
	FirstEventTime  string            `json:"first_event_time"`
	LastEventTime   string            `json:"last_event_time"`
	EventCount      int64             `json:"event_count"`
	HitCount        int32             `json:"hit_count"`
	SampleEventIDs  []string          `json:"sample_event_ids"`
	Fields          map[string]string `json:"fields"`
	MITRETechniques []string          `json:"mitre_techniques"`
	MITRETactics    []string          `json:"mitre_tactics"`
	DetectedAt      string            `json:"detected_at"`
	CreatedAt       string            `json:"created_at"`
	UpdatedAt       string            `json:"updated_at"`
}

// toJSON đổi một dòng của kho thành đối tượng JSON; thời điểm ở UTC, slice và map nil thành rỗng.
func toJSON(a store.Alert) alertJSON {
	at := func(v time.Time) string { return v.UTC().Format(timeFormat) }
	fields := a.Fields
	if fields == nil {
		fields = map[string]string{}
	}
	return alertJSON{
		AlertID: a.AlertID,
		RuleID:  a.RuleID, RuleVersion: a.RuleVersion, RuleName: a.RuleName,
		Origin: a.Origin, OriginRef: a.OriginRef, Severity: a.Severity.String(), RiskScore: a.RiskScore,
		EntityKey: a.EntityKey, WindowStart: at(a.WindowStart),
		FirstEventTime: at(a.FirstEventTime), LastEventTime: at(a.LastEventTime),
		EventCount: a.EventCount, HitCount: a.HitCount,
		// append vào slice rỗng: nil thành [] chứ không thành null.
		SampleEventIDs:  append([]string{}, a.SampleEventIDs...),
		Fields:          fields,
		MITRETechniques: append([]string{}, a.MITRETechniques...),
		MITRETactics:    append([]string{}, a.MITRETactics...),
		DetectedAt:      at(a.DetectedAt), CreatedAt: at(a.CreatedAt), UpdatedAt: at(a.UpdatedAt),
	}
}
