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

// Dashboards mở trang dashboard thay cho một người đã qua kiểm quyền. *dashboard.Service cài nó.
type Dashboards interface {
	Pages() []dashboard.Page
	View(ctx context.Context, by auth.Principal, req dashboard.Request, from dashboard.Origin) (dashboard.Result, error)
}

var _ Dashboards = (*dashboard.Service)(nil)

// Phần trang web không import dashboard (kien-truc 3.3 chỉ có api → dashboard), nên nó gọi tên kiểu qua các bí danh này.
type (
	// DashboardRequest là một lượt xem trang.
	DashboardRequest = dashboard.Request
	// DashboardResult là một trang đã có số hay đang tính.
	DashboardResult = dashboard.Result
	// DashboardPage là một trang như tệp khai.
	DashboardPage = dashboard.Page
)

// auditRecorder ghi dòng kiểm toán của một lượt xem, không kèm thay đổi dữ liệu nào.
type auditRecorder struct{ db pgdb.Beginner }

// Record ghi e trong một giao dịch riêng, hạn queryTimeout; trả nil chỉ khi dòng đã commit.
func (a auditRecorder) Record(ctx context.Context, e audit.Entry) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return audit.Do(ctx, a.db, func(pgx.Tx) (audit.Entry, error) { return e, nil })
}

// dashboardRoutes là các đường của trang dashboard. Cả hai cần quyền tìm sự kiện, vì số của một ô là kết quả một câu
// tìm. Xem trang có Action để lần bị từ chối ghi đúng việc.
func (h *Handler) dashboardRoutes() []Route {
	return []Route{
		{Pattern: "GET /v1/dashboards", Perm: auth.EventsSearch, Handler: h.adapt(h.listDashboards)},
		{Pattern: "GET /v1/dashboards/{id}", Perm: auth.EventsSearch, Action: dashboard.ViewAction, Handler: h.adapt(h.viewDashboard)},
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
	Size  struct {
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

// listDashboards là GET /v1/dashboards: mọi trang đi kèm, không có số.
func (h *Handler) listDashboards(r *http.Request, _ Caller) ([]byte, *apiError) {
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	list := []dashboardSummary{}
	for _, p := range h.dashboards.Pages() {
		list = append(list, dashboardSummary{ID: p.ID, Name: p.Name, Vars: variablesOf(p, nil), Panels: len(p.Panels)})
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

// panelJSON đổi một ô sang JSON; giờ viết UTC như mọi giờ của REST.
func panelJSON(p dashboard.Panel) dashboardPanel {
	out := dashboardPanel{
		Title: p.Spec.Title, Viz: string(p.Spec.Viz), Query: p.Query, State: string(p.State),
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

// parseViewParams đọc tham số của một lượt xem: earliest, latest, var.<tên>, mỗi cái nhiều nhất một lần. Tham số lạ hay
// lặp là 400, để người gọi gõ sai không nhận một trang khác điều họ hỏi.
func parseViewParams(r *http.Request) (dashboard.Request, *apiError) {
	const want = "Allowed parameters are earliest, latest and var.<name>, each at most once"
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return dashboard.Request{}, badParameter(want)
	}
	req := dashboard.Request{Page: r.PathValue("id"), Vars: map[string]string{}}
	for key, v := range values {
		if len(v) != 1 {
			return dashboard.Request{}, badParameter(want)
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
			return dashboard.Request{}, badParameter(want)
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
