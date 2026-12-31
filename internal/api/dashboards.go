package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/dashboard"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// REST của trang dashboard (LLD 11b mục 2.7). Hợp đồng: thêm trường được, đổi hay bỏ trường thì sang /v2.

// Dashboards mở trang dashboard thay cho một người đã qua kiểm quyền: danh sách, xem và lấy tệp, không có đường ghi
// (ADR-0063). *dashboard.Service cài nó.
type Dashboards interface {
	List(ctx context.Context, by auth.Principal) ([]dashboard.Listed, error)
	View(ctx context.Context, by auth.Principal, req dashboard.Request, from dashboard.Origin) (dashboard.Result, error)
	Source(ctx context.Context, by auth.Principal, id string) (dashboard.File, error)
}

// DashboardEditor là việc ghi trên trang người dùng, chỉ trang web dùng: mọi POST của web qua kiểm CSRF, còn REST không
// ghi được trang. *dashboard.Service cài nó và tự xét quyền ở từng việc.
type DashboardEditor interface {
	Editing(ctx context.Context, by auth.Principal, id string) (dashboard.Editing, error)
	Create(ctx context.Context, by auth.Principal, d dashboard.Draft, from dashboard.Origin) (string, error)
	Update(ctx context.Context, by auth.Principal, id string, revision int, d dashboard.Draft, from dashboard.Origin) error
	Copy(ctx context.Context, by auth.Principal, id string, from dashboard.Origin) (string, error)
	SetShared(ctx context.Context, by auth.Principal, id string, shared bool, from dashboard.Origin) (bool, error)
	Import(ctx context.Context, by auth.Principal, data []byte, from dashboard.Origin) (string, error)
	Delete(ctx context.Context, by auth.Principal, id string, from dashboard.Origin) error
}

// WebDashboards là thứ trang web cần: đọc như REST và ghi.
type WebDashboards interface {
	Dashboards
	DashboardEditor
}

var _ WebDashboards = (*dashboard.Service)(nil)

// Phần trang web không import dashboard (kien-truc 3.3 chỉ có api → dashboard), nên nó gọi tên kiểu qua các bí danh này.
type (
	// DashboardRequest là một lượt xem trang.
	DashboardRequest = dashboard.Request
	// DashboardResult là một trang đã có số hay đang tính.
	DashboardResult = dashboard.Result
	// DashboardPage là một trang như tệp khai.
	DashboardPage = dashboard.Page
	// DashboardPanelSpec là một ô như tệp khai.
	DashboardPanelSpec = dashboard.PanelSpec
	// DashboardPanel là một ô kèm số của nó.
	DashboardPanel = dashboard.Panel
	// DashboardSeenInfo là phần chữ cạnh bảng của ô "seen".
	DashboardSeenInfo = dashboard.SeenInfo
	// DashboardOrigin là nơi yêu cầu tới, đi vào dòng kiểm toán.
	DashboardOrigin = dashboard.Origin
	// DashboardInputError là tham số người xem đưa sai.
	DashboardInputError = dashboard.InputError
	// DashboardViz là kiểu vẽ của một ô.
	DashboardViz = dashboard.Viz
	// DashboardListed là một dòng của danh sách trang.
	DashboardListed = dashboard.Listed
	// DashboardAccess là việc người xem làm được với một trang.
	DashboardAccess = dashboard.Access
	// DashboardDraft là một trang như form sửa thấy nó.
	DashboardDraft = dashboard.Draft
	// DashboardDraftVar là một biến của form.
	DashboardDraftVar = dashboard.DraftVar
	// DashboardDraftPanel là một ô của form.
	DashboardDraftPanel = dashboard.DraftPanel
	// DashboardEditing là trang đang được chủ sửa.
	DashboardEditing = dashboard.Editing
	// DashboardPanelError là lỗi nằm ở một ô.
	DashboardPanelError = dashboard.PanelError
	// DashboardVarError là lỗi nằm ở một biến.
	DashboardVarError = dashboard.VarError
	// DashboardInvalidError là trang bị từ chối vì nội dung.
	DashboardInvalidError = dashboard.InvalidError
	// DashboardLimitError là đã đủ số trang.
	DashboardLimitError = dashboard.LimitError
)

// Hằng và lỗi của trang dashboard mà phần web cần.
const (
	ActionDashboardView   = dashboard.ViewAction
	ActionDashboardCreate = dashboard.ActionCreate
	ActionDashboardUpdate = dashboard.ActionUpdate
	ActionDashboardDelete = dashboard.ActionDelete
	// ActionDashboardShare là tên của đường bật và tắt chia sẻ; dòng kiểm toán của lượt tắt mang "dashboard.unshare".
	ActionDashboardShare = dashboard.ActionShare

	DashboardCodeBusy            = dashboard.CodeBusy
	DashboardCodeBadVariable     = dashboard.CodeBadVariable
	DashboardCodeBadPanel        = dashboard.CodeBadPanel
	DashboardCodeNeedsAllSources = dashboard.CodeNeedsAllSources

	DashboardDone    = dashboard.StateDone
	DashboardStale   = dashboard.StateStale
	DashboardPending = dashboard.StatePending
	DashboardFailed  = dashboard.StateFailed

	DashboardNumber = dashboard.VizNumber
	DashboardLine   = dashboard.VizLine
	DashboardBar    = dashboard.VizBar
	DashboardTable  = dashboard.VizTable
	DashboardMap    = dashboard.VizMap
	DashboardAttack = dashboard.VizAttack
)

// Lỗi của Dashboards và DashboardEditor mà phần web phân biệt.
var (
	ErrNoDashboard          = dashboard.ErrNoPage
	ErrDashboardForbidden   = dashboard.ErrForbidden
	ErrDashboardNotOwner    = dashboard.ErrNotOwner
	ErrDashboardStale       = dashboard.ErrStale
	ErrDashboardNotCopyable = dashboard.ErrNotCopyable
	ErrDashboardOwnerless   = dashboard.ErrOwnerless
)

// Trần của một trang, để form biết lúc nào thôi thêm ô và biến.
const (
	DashboardMaxPanels = dashboard.MaxPanels
	DashboardMaxVars   = dashboard.MaxVars
)

// auditRecorder ghi dòng kiểm toán của một lượt xem, không kèm thay đổi dữ liệu nào.
type auditRecorder struct{ db pgdb.Beginner }

// Record ghi e trong một giao dịch riêng, hạn queryTimeout; trả nil chỉ khi dòng đã commit.
func (a auditRecorder) Record(ctx context.Context, e audit.Entry) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return audit.Do(ctx, a.db, func(pgx.Tx) (audit.Entry, error) { return e, nil })
}

// dashboardRoutes là các đường của trang dashboard. Cả ba cần quyền tìm sự kiện, vì số của một ô là kết quả một câu
// tìm. Xem trang có Action để lần bị từ chối ghi đúng việc. Không có đường ghi (ADR-0063).
func (h *Handler) dashboardRoutes() []Route {
	return []Route{
		{Pattern: "GET /v1/dashboards", Perm: auth.EventsSearch, Handler: h.adapt(h.listDashboards)},
		{Pattern: "GET /v1/dashboards/{id}", Perm: auth.EventsSearch, Action: dashboard.ViewAction, Handler: h.adapt(h.viewDashboard)},
		{Pattern: "GET /v1/dashboards/{id}/source", Perm: auth.EventsSearch, Handler: h.named(h.dashboardSource)},
	}
}

// dashboardVar là một biến trong phản hồi; Value chỉ có ở phản hồi của một lượt xem.
type dashboardVar struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Field string `json:"field"`
	Value string `json:"value,omitempty"`
}

// dashboardSummary là một mục của GET /v1/dashboards.
type dashboardSummary struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Vars   []dashboardVar `json:"vars"`
	Panels int            `json:"panels"`
	// Ba trường của trang người dùng; vắng ở trang đi kèm.
	Owner  string `json:"owner,omitempty"`
	Shared bool   `json:"shared,omitempty"`
	Mine   bool   `json:"mine,omitempty"`
}

// dashboardView là thân của GET /v1/dashboards/{id}.
type dashboardView struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Earliest       string           `json:"earliest"`
	Latest         string           `json:"latest"`
	RefreshSeconds int              `json:"refresh_seconds,omitempty"`
	Vars           []dashboardVar   `json:"vars"`
	Panels         []dashboardPanel `json:"panels"`
}

// dashboardPanel là một ô trong phản hồi. Các trường số vắng khi chưa có số.
type dashboardPanel struct {
	Title string `json:"title"`
	Viz   string `json:"viz"`
	// Of là cột tổng của một ô tỉ lệ; vắng ở ô thường.
	Of   string `json:"of,omitempty"`
	Size struct {
		W int `json:"w"`
		H int `json:"h"`
	} `json:"size"`
	Query   string          `json:"query,omitempty"`
	State   string          `json:"state"`
	Columns []string        `json:"columns,omitempty"`
	Rows    [][]string      `json:"rows,omitempty"`
	At      string          `json:"at,omitempty"`
	From    string          `json:"from,omitempty"`
	To      string          `json:"to,omitempty"`
	Partial []string        `json:"partial,omitempty"`
	Error   *dashboardError `json:"error,omitempty"`
}

// dashboardError là lỗi của một ô.
type dashboardError struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// variablesOf đổi biến của một trang sang JSON; values nil thì không có value.
func variablesOf(page dashboard.Page, values map[string]string) []dashboardVar {
	out := make([]dashboardVar, len(page.Vars))
	for i, v := range page.Vars {
		out[i] = dashboardVar{Name: v.Name, Label: v.Label, Field: v.Field.String(), Value: values[v.Name]}
	}
	return out
}

// listDashboards là GET /v1/dashboards: trang đi kèm và trang người dùng mà người gọi mở được, không có số. Trang riêng
// của người khác không có trong REST, kể cả với users.write: tên của chúng chỉ cần ở web, nơi có nút xoá.
func (h *Handler) listDashboards(r *http.Request, by Caller) ([]byte, *apiError) {
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	pages, err := h.dashboards.List(r.Context(), by.Principal)
	if err != nil {
		return nil, h.dashboardProblem(r.Context(), err)
	}
	list := []dashboardSummary{}
	for _, p := range pages {
		if !p.Openable {
			continue
		}
		list = append(list, dashboardSummary{
			ID: p.ID, Name: p.Name, Vars: variablesOf(dashboard.Page{Vars: p.Vars}, nil), Panels: p.Panels,
			Owner: p.Owner, Shared: p.Shared, Mine: p.Mine,
		})
	}
	return encode(struct {
		Dashboards []dashboardSummary `json:"dashboards"`
	}{Dashboards: list})
}

// viewDashboard là GET /v1/dashboards/{id}?earliest=&latest=&var.<tên>=: trang với số của mỗi ô theo quyền người gọi.
func (h *Handler) viewDashboard(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	req, apiErr := parseViewParams(r)
	if apiErr != nil {
		return nil, apiErr
	}
	res, err := h.dashboards.View(r.Context(), by.Principal, req, dashboard.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID})
	if err != nil {
		return nil, h.dashboardProblem(r.Context(), err)
	}
	h.storeUp(true)
	out := dashboardView{
		ID: res.Page.ID, Name: res.Page.Name, Earliest: res.Earliest, Latest: res.Latest,
		RefreshSeconds: int(res.Page.Refresh / time.Second), Vars: variablesOf(res.Page, res.Vars),
		Panels: make([]dashboardPanel, len(res.Panels)),
	}
	for i, p := range res.Panels {
		out.Panels[i] = panelJSON(p)
	}
	return encode(out)
}

// dashboardSource là GET /v1/dashboards/{id}/source: tệp YAML của trang đúng như đang lưu (hay như trong binary), để
// sao lưu hay chuyển trang sang bản cài khác. Trang riêng của người khác là 404 như mọi đường. Không chạy câu nào, nên
// không cần đường đọc sự kiện sẵn sàng.
func (h *Handler) dashboardSource(w http.ResponseWriter, r *http.Request, by Caller) {
	res := w.(*response)
	if r.URL.RawQuery != "" {
		h.reply(res, r, nil, badParameter("This path takes no parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	file, err := h.dashboards.Source(ctx, by.Principal, r.PathValue("id"))
	if err != nil {
		h.reply(res, r, nil, h.dashboardProblem(r.Context(), err))
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(file.Data) //nolint:gosec // G705: không phải HTML, kèm nosniff; lỗi ghi nghĩa là client đã đi
}

// panelJSON đổi một ô sang JSON; giờ viết UTC như mọi giờ của REST.
func panelJSON(p dashboard.Panel) dashboardPanel {
	out := dashboardPanel{
		Title: p.Spec.Title, Viz: string(p.Spec.Viz), Of: p.Spec.Of, Query: p.Query, State: string(p.State),
		Columns: p.Columns, Rows: p.Rows, Partial: p.Partial,
	}
	out.Size.W, out.Size.H = p.Spec.Width, p.Spec.Height
	if !p.At.IsZero() {
		out.At, out.From, out.To = utc(p.At), utc(p.From), utc(p.To)
	}
	if p.ErrorCode != "" {
		out.Error = &dashboardError{Code: p.ErrorCode, Detail: p.ErrorText}
	}
	return out
}

// utc viết một mốc theo timeFormat của REST.
func utc(t time.Time) string { return t.UTC().Format(timeFormat) }

// parseViewParams đọc tham số của một lượt xem REST; lỗi là 400.
func parseViewParams(r *http.Request) (dashboard.Request, *apiError) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err == nil {
		var req dashboard.Request
		if req, err = ParseDashboardQuery(r.PathValue("id"), values); err == nil {
			return req, nil
		}
	}
	return dashboard.Request{}, badParameter("Allowed parameters are earliest, latest and var.<name>, each at most once")
}

// errDashboardParams là tham số lạ hay lặp.
var errDashboardParams = errors.New("unknown or repeated dashboard parameter")

// ParseDashboardQuery đọc tham số của một lượt xem trang id: earliest, latest, var.<tên>, mỗi cái nhiều nhất một lần.
// Dùng chung cho REST và trang web, để hai cửa nhận đúng cùng thứ. Tham số lạ hay lặp là lỗi, để người gọi gõ sai không
// nhận một trang khác điều họ hỏi. Giá trị chưa được kiểm ở đây: Dashboards.View kiểm và trả *DashboardInputError.
func ParseDashboardQuery(id string, values url.Values) (DashboardRequest, error) {
	req := dashboard.Request{Page: id, Vars: map[string]string{}}
	for key, v := range values {
		if len(v) != 1 {
			return dashboard.Request{}, errDashboardParams
		}
		name, isVar := strings.CutPrefix(key, "var.")
		switch {
		case key == "earliest":
			req.Earliest = v[0]
		case key == "latest":
			req.Latest = v[0]
		case isVar && name != "":
			req.Vars[name] = v[0]
		default:
			return dashboard.Request{}, errDashboardParams
		}
	}
	return req, nil
}

// dashboardProblem đổi lỗi của View thành phản hồi. Còn lại là không ghi được kiểm toán: PostgreSQL, 503.
func (h *Handler) dashboardProblem(requestCtx context.Context, err error) *apiError {
	var input *dashboard.InputError
	switch {
	case errors.Is(err, dashboard.ErrNoPage):
		return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such dashboard"}
	case errors.Is(err, dashboard.ErrForbidden):
		return &apiError{status: http.StatusForbidden, kind: contract.ProblemForbidden, title: "Not allowed", detail: "You may not search events"}
	case errors.As(err, &input):
		return badParameter(input.Error())
	}
	return h.storeError(requestCtx, err)
}
