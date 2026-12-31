package web

// Trang dashboard (LLD 11b mục 3): danh sách trang, một trang với hình của mỗi ô, và riêng phần các ô cho lượt tự làm
// mới. Số lấy từ api.Dashboards, cùng dịch vụ với REST, nên quyền, kiểm toán và việc dùng chung kết quả không khác nhau
// giữa hai cửa.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// pendingRecheck là giây tới lần hỏi lại khi còn ô đang tính.
const pendingRecheck = 5

// dashboardSpans là các khoảng giờ của form, giá trị là mốc đầu như REST nhận.
var dashboardSpans = []struct{ value, name string }{
	{"-15m", "15 phút qua"}, {"-1h", "1 giờ qua"}, {"-24h", "24 giờ qua"}, {"-7d", "7 ngày qua"}, {"-30d", "30 ngày qua"},
}

// dashboardLink là một dòng của danh sách trang.
type dashboardLink struct {
	Href, Name string
	Panels     int
	Owner      string
	Shared     bool
	// Delete là địa chỉ form xoá, chỉ ở trang người này không mở được mà được xoá.
	Delete string
}

// dashboardListData là danh sách trang, chia theo việc người xem làm được.
type dashboardListData struct {
	Builtin, Mine, Shared []dashboardLink
	// Others là trang riêng của người khác: người có users.write thấy tên để xoá, không mở được.
	Others []dashboardLink
}

// dashboardData là dữ liệu của một trang dashboard. Latest khác rỗng khi địa chỉ nêu mốc cuối khác "now": form giữ nó
// trong ô ẩn để bấm "Xem" không đổi khoảng người xem đang đọc.
type dashboardData struct {
	ID string
	// Info nói trang của ai; các cờ Can… quyết nút nào hiện.
	Info                                              string
	CanEdit, CanCopy, CanDelete, CanShare, CanUnshare bool
	Ranges                                            []rangeOption
	Latest                                            string
	Vars                                              []varInput
	// Refresh là địa chỉ lấy lại phần các ô; rỗng khi trang không có gì để chờ.
	Refresh string
	Panels  panelsData
	Geo     bool // có ô đọc trường GeoIP, nên trang ghi công nguồn của nó
}

// varInput là ô nhập của một biến. Value mang slot của chữ vừa gõ (xem typed), Seen là chữ nói trang đang xem gì.
type varInput struct {
	Name, Label, Value, Seen string
}

// panelsData là phần các ô. Next là giây tới lần tự hỏi lại, 0 là thôi.
type panelsData struct {
	Next   int
	Panels []panelView
}

// panelView là một ô trên trang: tiêu đề, chỗ trên lưới, trạng thái bằng chữ, và hình.
type panelView struct {
	Title         string
	Width, Height int
	Note          string
	Pending       bool
	Error         string
	Partial       []flagRow
	Chart         *chart
	Attack        *coverageData // chỉ ô "viz: attack"; do attackPanels điền
}

// dashboardList là GET /dashboards: trang đi kèm, trang của mình, trang người khác chia sẻ.
func (s *Site) dashboardList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	pages, err := s.dashboards.List(ctx, who)
	switch {
	case errors.Is(err, api.ErrDashboardForbidden):
		s.Refuse(w, r, who, nil)
		return
	case err != nil:
		s.failed(w, r, err)
		return
	}
	var data dashboardListData
	for _, p := range pages {
		link := dashboardLink{
			Href: "/dashboards/" + url.PathEscape(p.ID), Name: p.Name, Panels: p.Panels, Owner: p.Owner, Shared: p.Shared,
		}
		switch {
		case p.Builtin:
			data.Builtin = append(data.Builtin, link)
		case p.Mine:
			data.Mine = append(data.Mine, link)
		case p.Openable:
			data.Shared = append(data.Shared, link)
		default:
			link.Delete = link.Href + "/delete"
			data.Others = append(data.Others, link)
		}
	}
	s.render(w, r, http.StatusOK, s.pages.dashboards, view{Title: "Bảng số", Who: who, Data: data})
}

// dashboardPage là GET /dashboards/{id}: form khoảng giờ và biến, rồi mọi ô với số của nó.
func (s *Site) dashboardPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	res, ok := s.viewDashboard(w, r, who, false)
	if !ok {
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := dashboardData{
		ID: res.Page.ID, Panels: panelsOf(res, zone), Info: pageInfo(res.Access, zone),
		CanEdit: res.Access.CanEdit, CanCopy: res.Access.CanCopy, CanDelete: res.Access.CanDelete,
		CanShare: res.Access.CanShare, CanUnshare: res.Access.CanUnshare,
	}
	s.attackPanels(r.Context(), who, res, &data.Panels)
	// Kế hoạch của ô là câu đã thế biến, nên biến lọc theo nước chỉ tính khi người xem điền nó. Ô không có kế hoạch là ô
	// hỏng vì giá trị biến, không hiện số nào.
	data.Geo = slices.ContainsFunc(res.Panels, func(p api.DashboardPanel) bool { return p.Plan != nil && p.Plan.ReadsGeo() })
	data.Ranges = rangeOptions(res.Earliest)
	if res.Latest != "now" {
		data.Latest = res.Latest
	}
	var echoes []typed
	for _, v := range res.Page.Vars {
		value := res.Vars[v.Name]
		echo := newTyped(value)
		echoes = append(echoes, echo)
		seen := value
		if value == "" {
			seen = "mọi " + v.Label
		}
		data.Vars = append(data.Vars, varInput{Name: v.Name, Label: v.Label, Value: echo.slot, Seen: seen})
	}
	if data.Panels.Next > 0 {
		data.Refresh = "/dashboards/" + res.Page.ID + "/panels?" + viewQuery(res)
	}
	s.render(w, r, http.StatusOK, s.pages.dashboard, view{Title: res.Page.Name, Who: who, Data: data}, echoes...)
}

// pageInfo nói một trang là của ai và sửa lúc nào: người trực cần biết trước khi tin số trên trang người khác dựng
// (T-101).
func pageInfo(a api.DashboardAccess, zone *time.Location) string {
	var who string
	switch {
	case a.Builtin:
		return "Trang đi kèm siem-go."
	case a.Mine:
		who = "Trang của bạn"
	case a.Owner == "":
		who = "Trang chung không chủ, nhập từ dòng lệnh"
	default:
		who = "Trang của " + a.Owner
	}
	if a.Shared {
		who += ", đang chia sẻ"
	} else {
		who += ", riêng"
	}
	return who + ". Sửa lần cuối " + localtime.Format(a.UpdatedAt, zone) + "."
}

// rangeOptions là các khoảng giờ của form, với earliest đang chọn. Mốc đầu do người viết địa chỉ đặt thì thành một mục
// riêng, để form không lặng lẽ đổi khoảng.
func rangeOptions(earliest string) []rangeOption {
	var out []rangeOption
	found := false
	for _, span := range dashboardSpans {
		out = append(out, rangeOption{Value: span.value, Name: span.name, Selected: span.value == earliest})
		found = found || span.value == earliest
	}
	if !found {
		out = append(out, rangeOption{Value: earliest, Name: "Từ " + earliest, Selected: true})
	}
	return out
}

// dashboardPanels là GET /dashboards/{id}/panels: riêng phần các ô, cho JavaScript thay vào trang. Đường Passive: không
// kéo dài phiên, và dòng kiểm toán ghi auto.
func (s *Site) dashboardPanels(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	res, ok := s.viewDashboard(w, r, who, true)
	if !ok {
		return
	}
	panels := panelsOf(res, localtime.Zone(who.TimeZone))
	s.attackPanels(r.Context(), who, res, &panels)
	s.execute(w, r, http.StatusOK, s.pages.dashboard, "panels", panels)
}

// attackPanels điền lưới ATT&CK vào những ô "viz: attack". dashboard.Service không chạy câu cho ô đó, nên số lấy ở đây,
// từ cùng bàn đọc với /coverage và theo quyền của người xem. Đọc độ phủ một lần cho cả trang, và chỉ khi trang có ô
// attack. Đọc hỏng thì riêng ô đó mang câu lỗi, các ô khác vẫn vẽ (kế hoạch 3B mục 3B.8, "Khi hỏng").
func (s *Site) attackPanels(ctx context.Context, who auth.Principal, res api.DashboardResult, out *panelsData) {
	var (
		data *coverageData
		read bool
		fail string
	)
	for i, p := range res.Panels {
		if p.Spec.Viz != api.DashboardAttack {
			continue
		}
		if !read {
			read = true
			got, err := s.coverageDesk.Coverage(ctx, who)
			if err != nil {
				s.log.ErrorContext(ctx, "dashboard coverage panel failed", logging.KeyError, err)
				fail = "Không đọc được độ phủ ATT&CK. Tải lại sau giây lát."
			} else {
				d := coveragePage(got, localtime.Zone(who.TimeZone))
				d.CanRules = who.Allows(auth.RulesRead)
				data = &d
			}
		}
		out.Panels[i].Attack, out.Panels[i].Error = data, fail
	}
}

// viewDashboard đọc tham số, hỏi số, và trả lời lỗi. ok = false là đã trả lời xong.
func (s *Site) viewDashboard(w http.ResponseWriter, r *http.Request, who auth.Principal, auto bool) (api.DashboardResult, bool) {
	var none api.DashboardResult
	values, err := url.ParseQuery(r.URL.RawQuery)
	var req api.DashboardRequest
	if err == nil {
		req, err = api.ParseDashboardQuery(r.PathValue("id"), values)
	}
	if err != nil {
		s.render(w, r, http.StatusBadRequest, s.pages.message,
			view{Title: "Địa chỉ sai", Who: who, Data: "Chỉ nhận earliest, latest và var.<tên>, mỗi thứ một lần."})
		return none, false
	}
	req.Auto = auto
	return s.askDashboard(w, r, who, req)
}

// askDashboard hỏi số của req thay cho who và trả lời mọi lỗi; trang bảng số và trang hồ sơ dùng chung. ok = false là đã
// trả lời xong.
func (s *Site) askDashboard(w http.ResponseWriter, r *http.Request, who auth.Principal, req api.DashboardRequest) (api.DashboardResult, bool) {
	var none api.DashboardResult
	from := origin(w, r)
	ctx, cancel := context.WithTimeout(r.Context(), loginTimeout+queryTimeout)
	defer cancel()
	res, err := s.dashboards.View(ctx, who, req, api.DashboardOrigin{ClientIP: from.ClientIP, RequestID: from.RequestID})
	var input *api.DashboardInputError
	switch {
	case err == nil:
		return res, true
	case errors.Is(err, api.ErrNoDashboard):
		s.NotFound(w, r)
	case errors.Is(err, api.ErrDashboardForbidden):
		s.Refuse(w, r, who, nil)
	case errors.As(err, &input):
		s.render(w, r, http.StatusBadRequest, s.pages.message,
			view{Title: "Tham số sai", Who: who, Data: input.Error()})
	default:
		s.failed(w, r, err)
	}
	return none, false
}

// viewQuery viết lại khoảng và biến của một lượt xem thành tham số địa chỉ, để lượt tự làm mới hỏi đúng cùng điều đó.
func viewQuery(res api.DashboardResult) string {
	q := url.Values{"earliest": {res.Earliest}, "latest": {res.Latest}}
	for name, value := range res.Vars {
		if value != "" {
			q.Set("var."+name, value)
		}
	}
	return q.Encode()
}

// panelsOf đổi kết quả thành dữ liệu của phần các ô, và quyết định bao giờ hỏi lại: còn ô đang tính thì sớm, không thì
// theo nhịp trang khai.
func panelsOf(res api.DashboardResult, zone *time.Location) panelsData {
	out := panelsData{Next: int(res.Page.Refresh / time.Second)}
	for _, p := range res.Panels {
		v := panelView{Title: p.Spec.Title, Width: p.Spec.Width, Height: p.Spec.Height, Note: panelNote(p, zone)}
		if p.Seen != nil {
			v.Note = seenNote(p.Seen, zone) + " " + v.Note
		}
		switch p.State {
		case api.DashboardDone, api.DashboardStale:
			// Ô attack không có bảng để vẽ hình; lưới của nó do attackPanels điền.
			if p.Spec.Viz != api.DashboardAttack {
				c := drawPanel(p, zone)
				v.Chart = &c
			}
		case api.DashboardPending:
			v.Pending = true
			out.Next = pendingRecheck
		case api.DashboardFailed:
		}
		if p.ErrorCode != "" {
			v.Error = panelFailure(p.ErrorCode)
		}
		for _, flag := range p.Partial {
			v.Partial = append(v.Partial, flagRow{Name: flag, Why: flagTexts[flag]})
		}
		out.Panels = append(out.Panels, v)
	}
	return out
}

// panelFailure nói vì sao một ô hỏng, bằng cùng câu với trang tìm kiếm cho cùng mã.
func panelFailure(code string) string {
	switch code {
	case api.DashboardCodeBusy:
		return "Quá nhiều ô đang chờ tính. Tải lại sau giây lát."
	case api.DashboardCodeBadVariable:
		return "Giá trị biến không hợp với một trường mà ô này so."
	case api.DashboardCodeBadPanel:
		return "Ô này được lưu bằng một bản siem-go khác và bản này không chạy được nó. Chủ trang sửa lại ô hay xoá ô."
	case api.DashboardCodeNeedsAllSources:
		return "Cần quyền mọi nguồn: ô này đọc lịch sử lần đầu thấy, gom từ tất cả các nguồn."
	}
	if text, ok := failures[code]; ok {
		return text
	}
	return "Ô này hỏng, mã " + strconv.Quote(code) + "."
}
