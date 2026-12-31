package web

// Tạo, sửa, chép và xoá trang người dùng (LLD 14 mục 3.9, ADR-0063). Form không cần JavaScript: thêm, bớt và xếp ô là
// một lượt gửi form dựng lại form, chỉ nút "Lưu" mới ghi. Quyền nằm ở api.DashboardEditor (dashboard.Service), không ở
// đây; CSRF được api chặn trước khi tới handler.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// maxPageForm là trần thân form sửa trang: tệp 64 KiB mã hoá URL tệ nhất thành ba lần, cộng tên trường.
	maxPageForm = 256 << 10
	// pageSaveFailed là tiêu đề khi không đọc được form.
	pageSaveFailed = "Chưa lưu được trang"
)

// pageFormData là dữ liệu của form tạo và sửa trang. Chữ trong các ô nhập là chữ từ kho (qua bộ lọc) hay slot của chữ
// vừa gõ (xem typed).
type pageFormData struct {
	Action        string // địa chỉ form gửi tới
	Message       string
	Reload        string // địa chỉ mở bản mới nhất, khi người khác đã sửa
	Hidden        bool   // trang đang lưu có ký tự giấu mặt, nên lưu lại từ form sẽ đổi chúng
	Revision      int
	Name, Refresh string
	Vars          []formVar
	Panels        []formPanel
	CanAddVar     bool
	CanAddPanel   bool
}

// formVar là ô nhập của một biến; Index đếm từ 0 (tên trường), Number đếm từ 1 (chữ trên trang).
type formVar struct {
	Index, Number      int
	Name, Label, Field string
	Error              string
}

// formPanel là ô nhập của một ô trên trang.
type formPanel struct {
	Index, Number                   int
	Title, Query, Of, Width, Height string
	Vizes                           []formOption
	Error                           string
}

// formOption là một mục của ô chọn.
type formOption struct {
	Value, Name string
	Selected    bool
}

// pageVizes là năm cách vẽ trang người dùng được dùng, kèm chữ trên form.
var pageVizes = []struct{ value, name string }{
	{"table", "Bảng"}, {"number", "Một số"}, {"line", "Đường theo giờ"}, {"bar", "Cột"}, {"map", "Bản đồ"},
}

// formOf dựng dữ liệu form từ d. text biến mỗi chữ thành thứ mẫu in: chính nó (chữ từ kho) hay slot của chữ vừa gõ.
func formOf(action string, revision int, d api.DashboardDraft, text func(string) string) pageFormData {
	out := pageFormData{
		Action: action, Revision: revision, Name: text(d.Name), Refresh: text(d.Refresh),
		CanAddVar: len(d.Vars) <= api.DashboardMaxVars, CanAddPanel: len(d.Panels) <= api.DashboardMaxPanels,
	}
	for i, v := range d.Vars {
		out.Vars = append(out.Vars, formVar{Index: i, Number: i + 1, Name: text(v.Name), Label: text(v.Label), Field: text(v.Field)})
	}
	for i, p := range d.Panels {
		out.Panels = append(out.Panels, formPanel{
			Index: i, Number: i + 1, Title: text(p.Title), Query: text(p.Query), Of: text(p.Of), Width: text(p.Width), Height: text(p.Height),
			Vizes: vizOptions(p.Viz),
		})
	}
	return out
}

// vizOptions là các mục của ô chọn cách vẽ với selected đang chọn. Giá trị lạ (tệp do bản khác ghi) thành một mục riêng,
// để form không lặng lẽ đổi nó.
func vizOptions(selected string) []formOption {
	out := make([]formOption, 0, len(pageVizes)+1)
	found := false
	for _, v := range pageVizes {
		out = append(out, formOption{Value: v.value, Name: v.name, Selected: v.value == selected})
		found = found || v.value == selected
	}
	if !found && selected != "" {
		out = append(out, formOption{Value: selected, Name: selected, Selected: true})
	}
	return out
}

// echoForm dựng form từ chữ người dùng vừa gửi: mỗi chữ thành một slot, nên nó không qua bộ lọc ký tự giấu mặt và gửi
// lại đúng y.
func echoForm(action string, revision int, d api.DashboardDraft) (pageFormData, []typed) {
	var echoes []typed
	form := formOf(action, revision, d, func(s string) string {
		e := newTyped(s)
		echoes = append(echoes, e)
		return e.slot
	})
	return form, echoes
}

// renderPageForm trả form với mã status.
func (s *Site) renderPageForm(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, title string,
	form pageFormData, echoes []typed,
) {
	s.render(w, r, status, s.pages.pageEdit, view{Title: title, Who: who, Data: form}, echoes...)
}

// dashboardNew là GET /dashboards/new: form trống với một ô.
func (s *Site) dashboardNew(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	d := api.DashboardDraft{Panels: []api.DashboardDraftPanel{blankPanel()}}
	form := formOf("/dashboards/new", 0, d, func(s string) string { return s })
	s.renderPageForm(w, r, who, http.StatusOK, "Tạo trang", form, nil)
}

// blankPanel là ô mới thêm vào form.
func blankPanel() api.DashboardDraftPanel {
	return api.DashboardDraftPanel{Viz: string(api.DashboardTable), Width: "6", Height: "3"}
}

// dashboardCreate là POST /dashboards/new: dựng lại form khi bấm nút xếp ô, lưu thành trang mới khi bấm "Lưu".
func (s *Site) dashboardCreate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxPageForm, pageSaveFailed) {
		return
	}
	d := readDraft(r.PostForm)
	if !applyAction(&d, r.PostForm.Get("action")) {
		form, echoes := echoForm("/dashboards/new", 0, d)
		s.renderPageForm(w, r, who, http.StatusOK, "Tạo trang", form, echoes)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id, err := s.dashboards.Create(ctx, who, d, dashboardOrigin(w, r))
	if err != nil {
		form, echoes := echoForm("/dashboards/new", 0, d)
		s.saveFailed(w, r, who, "Tạo trang", form, echoes, err)
		return
	}
	http.Redirect(w, r, "/dashboards/"+url.PathEscape(id), http.StatusSeeOther)
}

// dashboardEdit là GET /dashboards/{id}/edit: form của một trang mình sở hữu.
func (s *Site) dashboardEdit(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id := r.PathValue("id")
	editing, err := s.dashboards.Editing(ctx, who, id)
	if err != nil {
		s.dashboardRefused(w, r, who, err)
		return
	}
	form := formOf(editPath(id), editing.Revision, editing.Draft, func(s string) string { return s })
	form.Hidden = draftHides(editing.Draft)
	s.renderPageForm(w, r, who, http.StatusOK, "Sửa trang", form, nil)
}

// editPath là địa chỉ form sửa của trang id.
func editPath(id string) string { return "/dashboards/" + url.PathEscape(id) + "/edit" }

// draftHides cho biết có chữ nào của d mang ký tự mà trang sẽ hiện thành ⟨U+…⟩, tức lưu lại từ form sẽ đổi nó.
func draftHides(d api.DashboardDraft) bool {
	texts := []string{d.Name, d.Refresh}
	for _, v := range d.Vars {
		texts = append(texts, v.Name, v.Label, v.Field)
	}
	for _, p := range d.Panels {
		texts = append(texts, p.Title, p.Query, p.Of)
	}
	return slices.ContainsFunc(texts, func(t string) bool { return strings.ContainsFunc(lf(t), hidden) })
}

// dashboardUpdate là POST /dashboards/{id}/edit. Số bản đi trong ô ẩn: trang đã đổi từ lúc mở form thì không lưu, giữ
// chữ vừa gõ và giữ số bản cũ, nên bấm Lưu lần nữa vẫn không đè bản của người khác.
func (s *Site) dashboardUpdate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxPageForm, pageSaveFailed) {
		return
	}
	id := r.PathValue("id")
	revision, err := strconv.Atoi(r.PostForm.Get("revision"))
	if err != nil {
		revision = 0 // không khớp bản nào: thành câu "đã sửa ở chỗ khác", không lưu gì
	}
	d := readDraft(r.PostForm)
	if !applyAction(&d, r.PostForm.Get("action")) {
		form, echoes := echoForm(editPath(id), revision, d)
		s.renderPageForm(w, r, who, http.StatusOK, "Sửa trang", form, echoes)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.dashboards.Update(ctx, who, id, revision, d, dashboardOrigin(w, r)); err != nil {
		form, echoes := echoForm(editPath(id), revision, d)
		form.Reload = editPath(id)
		s.saveFailed(w, r, who, "Sửa trang", form, echoes, err)
		return
	}
	http.Redirect(w, r, "/dashboards/"+url.PathEscape(id), http.StatusSeeOther)
}

// saveFailed trả form kèm lý do chưa lưu, giữ chữ vừa gõ; lỗi quyền thì trang 403. Reload của form chỉ được giữ ở lỗi
// "đã sửa ở chỗ khác".
func (s *Site) saveFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, title string, form pageFormData,
	echoes []typed, err error,
) {
	reload := form.Reload
	form.Reload = ""
	status := http.StatusUnprocessableEntity
	var (
		invalid  *api.DashboardInvalidError
		limit    *api.DashboardLimitError
		panel    *api.DashboardPanelError
		variable *api.DashboardVarError
	)
	switch {
	case errors.As(err, &invalid):
		switch {
		case errors.As(err, &panel) && panel.Index < len(form.Panels):
			form.Panels[panel.Index].Error = "Ô này sai (" + panel.Field + "): " + panel.Err.Error()
			form.Message = fmt.Sprintf("Chưa lưu: xem ô %d.", panel.Index+1)
		case errors.As(err, &variable) && variable.Index < len(form.Vars):
			form.Vars[variable.Index].Error = "Biến này sai: " + variable.Error()
			form.Message = fmt.Sprintf("Chưa lưu: xem biến %d.", variable.Index+1)
		default:
			form.Message = "Chưa lưu: " + invalid.Error()
		}
	case errors.As(err, &limit):
		status, form.Message = http.StatusConflict, "Chưa lưu: "+limitText(limit)
	case errors.Is(err, api.ErrDashboardStale):
		status, form.Reload = http.StatusConflict, reload
		form.Message = "Trang đã được sửa ở chỗ khác từ lúc bạn mở nó, nên chưa lưu. Chữ bạn vừa gõ còn ở dưới; mở bản mới nhất ở thẻ khác rồi chép sang."
	case errors.Is(err, api.ErrNoDashboard):
		status, form.Message = http.StatusNotFound, "Trang này đã bị xoá ở chỗ khác, nên chưa lưu."
	case errors.Is(err, api.ErrDashboardForbidden), errors.Is(err, api.ErrDashboardNotOwner):
		s.Refuse(w, r, who, nil)
		return
	default:
		// PostgreSQL không ghi được (cả trang lẫn dòng kiểm toán): không gì đổi, và người dùng không mất chữ đã gõ.
		if r.Context().Err() != nil {
			return
		}
		s.log.WarnContext(r.Context(), "save dashboard page failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
		w.Header().Set("Retry-After", retryAfter)
		status, form.Message = http.StatusServiceUnavailable, unavailable(err)
	}
	s.renderPageForm(w, r, who, status, title, form, echoes)
}

// limitText nói trần số trang nào đã chạm.
func limitText(e *api.DashboardLimitError) string {
	if e.PerOwner {
		return fmt.Sprintf("bạn đã có %d trang. Xoá bớt một trang rồi làm lại.", e.Max)
	}
	return fmt.Sprintf("bản cài đã có %d trang. Xoá bớt một trang rồi làm lại.", e.Max)
}

// dashboardRefused trả lời lỗi của một việc không dựng lại form (mở form sửa, chép, xoá).
func (s *Site) dashboardRefused(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	var (
		limit   *api.DashboardLimitError
		invalid *api.DashboardInvalidError
	)
	refuse := func(status int, text string) {
		s.render(w, r, status, s.pages.message, view{Title: "Không làm được", Who: who, Data: text})
	}
	switch {
	case errors.Is(err, api.ErrNoDashboard):
		s.NotFound(w, r)
	case errors.Is(err, api.ErrDashboardForbidden), errors.Is(err, api.ErrDashboardNotOwner):
		s.Refuse(w, r, who, nil)
	case errors.Is(err, api.ErrDashboardNotCopyable):
		refuse(http.StatusConflict, "Trang này dùng phần chỉ trang đi kèm mới có, nên không chép được.")
	case errors.As(err, &limit):
		refuse(http.StatusConflict, "Chưa làm được: "+limitText(limit))
	case errors.As(err, &invalid):
		refuse(http.StatusUnprocessableEntity, "Trang gốc có chỗ không còn chạy được: "+invalid.Error())
	default:
		s.failed(w, r, err)
	}
}

// dashboardCopy là POST /dashboards/{id}/copy: chép trang thành một trang riêng của mình rồi mở bản chép.
func (s *Site) dashboardCopy(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Chưa chép được trang") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id, err := s.dashboards.Copy(ctx, who, r.PathValue("id"), dashboardOrigin(w, r))
	if err != nil {
		s.dashboardRefused(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/dashboards/"+url.PathEscape(id), http.StatusSeeOther)
}

// dashboardDelete là POST /dashboards/{id}/delete.
func (s *Site) dashboardDelete(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Chưa xoá được trang") {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.dashboards.Delete(ctx, who, r.PathValue("id"), dashboardOrigin(w, r)); err != nil {
		s.dashboardRefused(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/dashboards", http.StatusSeeOther)
}

// dashboardOrigin là nơi yêu cầu tới, cho dòng kiểm toán.
func dashboardOrigin(w http.ResponseWriter, r *http.Request) api.DashboardOrigin {
	from := origin(w, r)
	return api.DashboardOrigin{ClientIP: from.ClientIP, RequestID: from.RequestID}
}

// readDraft đọc form sửa trang. Số ô và biến bị chặn ở một quá trần: đủ để lúc lưu nói "quá nhiều", không đủ để một form
// giả bắt dựng hàng triệu mục.
func readDraft(form url.Values) api.DashboardDraft {
	d := api.DashboardDraft{Name: form.Get("name"), Refresh: form.Get("refresh")}
	for i := range formCount(form, "vars_count", api.DashboardMaxVars+1) {
		p := "var." + strconv.Itoa(i) + "."
		d.Vars = append(d.Vars, api.DashboardDraftVar{Name: form.Get(p + "name"), Label: form.Get(p + "label"), Field: form.Get(p + "field")})
	}
	for i := range formCount(form, "panels_count", api.DashboardMaxPanels+1) {
		p := "panel." + strconv.Itoa(i) + "."
		d.Panels = append(d.Panels, api.DashboardDraftPanel{
			Title: form.Get(p + "title"), Viz: form.Get(p + "viz"), Query: form.Get(p + "query"), Of: form.Get(p + "of"),
			Width: form.Get(p + "w"), Height: form.Get(p + "h"),
		})
	}
	return d
}

// formCount đọc một số đếm của form, trong [0, most].
func formCount(form url.Values, key string, most int) int {
	n, err := strconv.Atoi(form.Get(key))
	if err != nil || n < 0 {
		return 0
	}
	return min(n, most)
}

// applyAction làm nút vừa bấm trên form lên d, và trả true khi đó là "save". Nút lạ hay chỉ số ngoài khoảng thì không
// đổi gì: form được dựng lại y như đã gửi.
func applyAction(d *api.DashboardDraft, action string) bool {
	name, arg, _ := strings.Cut(action, ".")
	i, err := strconv.Atoi(arg)
	onPanel := err == nil && i >= 0 && i < len(d.Panels)
	switch name {
	case "save":
		return true
	case "add-panel":
		if len(d.Panels) <= api.DashboardMaxPanels {
			d.Panels = append(d.Panels, blankPanel())
		}
	case "remove-panel":
		if onPanel {
			d.Panels = slices.Delete(d.Panels, i, i+1)
		}
	case "up":
		if onPanel && i > 0 {
			d.Panels[i-1], d.Panels[i] = d.Panels[i], d.Panels[i-1]
		}
	case "down":
		if onPanel && i < len(d.Panels)-1 {
			d.Panels[i], d.Panels[i+1] = d.Panels[i+1], d.Panels[i]
		}
	case "add-var":
		if len(d.Vars) <= api.DashboardMaxVars {
			d.Vars = append(d.Vars, api.DashboardDraftVar{})
		}
	case "remove-var":
		if err == nil && i >= 0 && i < len(d.Vars) {
			d.Vars = slices.Delete(d.Vars, i, i+1)
		}
	}
	return false
}
