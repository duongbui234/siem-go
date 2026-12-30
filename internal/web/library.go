package web

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
)

// Trang kho luật đi kèm (LLD 13 mục 3.5, ADR-0058): /library và /library/{id}. Đường không nằm dưới /rules vì "library"
// là một mã luật hợp lệ. Quyền, kiểm toán, trần số luật và cổng rời nháp là của api.RuleDesk, chung với REST; trang chỉ
// đọc địa chỉ và viết câu trả lời bằng tiếng Việt. Mỗi form thêm đúng một luật: không có ô chọn nhiều, không có nút
// "thêm tất cả".

// unprovenText là câu trang nói khi cổng rời nháp chặn một luật Sigma (api.DetailUnprovenSigma).
const unprovenText = "luật này lấy từ SigmaHQ và chưa kêu trên mẫu thật nào của họ. Giữ nó ở nháp; thêm vào mục tests một " +
	"mẫu match là dòng log thô mà luật bắt được, lưu, rồi mới đổi chế độ."

// libraryLevels là các mức của ô lọc, cao trước, cùng tên như cột mức của trang cảnh báo.
var libraryLevels = []struct{ value, name string }{
	{"critical", "nghiêm trọng"}, {"high", "cao"}, {"medium", "vừa"}, {"low", "thấp"}, {"info", "thông tin"},
}

// choice là một mục của ô chọn.
type choice struct {
	Value, Name string
	Selected    bool
}

// libraryData là dữ liệu của trang danh sách kho.
type libraryData struct {
	Release    string
	Total      int
	LogSources []choice
	Levels     []choice
	Technique  string
	Rows       []libraryRow
	First      string // địa chỉ trang đầu; rỗng khi đang ở đó
	Next       string // địa chỉ trang sau; rỗng ở trang cuối
}

// libraryRow là một dòng của danh sách kho.
type libraryRow struct {
	ID, Name, Severity, LogSource, Technique, Author string
	Verified, Unchecked, Added                       bool
}

// libraryRuleData là dữ liệu của trang một luật của kho.
type libraryRuleData struct {
	ID, Severity, LogSource, Technique string
	Author, Reference                  string
	License, LicenseURL                string
	Source                             string
	Notes                              []string
	Verified, Unchecked                bool
	Added                              bool // bộ luật đã có mã này: liên kết sang nó thay cho nút thêm
	CanAdd                             bool
	Notice                             string // vì sao lần bấm thêm không được
}

// libraryLevel trả tên tiếng Việt của một mức của kho, hay chính chữ đó khi là mức trang chưa biết.
func libraryLevel(value string) string {
	for _, l := range libraryLevels {
		if l.value == value {
			return l.name
		}
	}
	return value
}

// libraryFilter đọc bộ lọc từ địa chỉ của trang. Mã kỹ thuật viết thường cũng nhận; giá trị lạ không bị từ chối ở đây,
// nó chỉ không khớp luật nào.
func libraryFilter(query url.Values) api.LibraryFilter {
	return api.LibraryFilter{
		LogSource: query.Get("log_source"),
		Technique: strings.ToUpper(strings.TrimSpace(query.Get("technique"))),
		Level:     query.Get("level"),
		Cursor:    query.Get("after"),
	}
}

// libraryHref trả địa chỉ của trang danh sách với bộ lọc f, bắt đầu sau con trỏ after (rỗng là trang đầu). Bộ lọc đi theo
// sang trang sau, nếu không trang hai sẽ là trang hai của cả kho.
func libraryHref(f api.LibraryFilter, after string) string {
	query := url.Values{}
	for _, p := range []struct{ name, value string }{
		{"log_source", f.LogSource}, {"technique", f.Technique}, {"level", f.Level}, {"after", after},
	} {
		if p.value != "" {
			query.Set(p.name, p.value)
		}
	}
	if len(query) == 0 {
		return "/library"
	}
	return "/library?" + query.Encode()
}

// libraryFailed trả trang cho một việc trên kho không làm được. Kho nằm trong binary, nên 503 ở đây thường là bản build
// hỏng chứ không phải cơ sở dữ liệu: câu "thử lại sau" chung sẽ chỉ sai chỗ cần xem.
func (s *Site) libraryFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	switch refused := refusal(err); {
	case refused != nil && refused.Status() == http.StatusNotFound:
		s.render(w, r, http.StatusNotFound, s.pages.message,
			view{Title: "Không có", Who: who, Data: "Kho luật đi kèm không có luật này."})
	case refused != nil && refused.Status() == http.StatusServiceUnavailable:
		s.render(w, r, refused.Status(), s.pages.message, view{
			Title: "Không đọc được kho luật", Who: who,
			Data: "Kho luật đi kèm của bản siem-go này không đọc được. Xem log của tiến trình api.",
		})
	default:
		s.ruleFailed(w, r, who, err)
	}
}

// libraryList là GET /library: một trang 50 luật của kho, lọc theo loại log, kỹ thuật ATT&CK và mức.
func (s *Site) libraryList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	filter := libraryFilter(r.URL.Query())
	page, err := s.rules.LibraryList(r.Context(), filter)
	if err != nil {
		s.libraryFailed(w, r, who, err)
		return
	}
	data := libraryData{Release: page.Release, Total: page.Total, Technique: filter.Technique}
	for _, name := range page.LogSources {
		data.LogSources = append(data.LogSources, choice{Value: name, Name: name, Selected: name == filter.LogSource})
	}
	for _, l := range libraryLevels {
		data.Levels = append(data.Levels, choice{Value: l.value, Name: l.name, Selected: l.value == filter.Level})
	}
	for _, x := range page.Rules {
		data.Rows = append(data.Rows, libraryRow{
			ID: x.RuleID, Name: x.Name, Severity: libraryLevel(x.Severity), LogSource: x.LogSource,
			Technique: strings.Join(x.Technique, ", "), Author: x.Author,
			Verified: x.Verified, Unchecked: x.Unchecked, Added: x.Added,
		})
	}
	if filter.Cursor != "" {
		data.First = libraryHref(filter, "")
	}
	if page.NextCursor != "" {
		data.Next = libraryHref(filter, page.NextCursor)
	}
	s.render(w, r, http.StatusOK, s.pages.library, view{Title: "Kho luật đi kèm", Who: who, Data: data})
}

// libraryPage là GET /library/{id}: một luật của kho, tệp sẽ được thêm, tác giả và giấy phép.
func (s *Site) libraryPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showLibraryRule(w, r, who, r.PathValue("id"), http.StatusOK, "")
}

// showLibraryRule đọc luật id của kho rồi trả trang của nó với mã status; notice là vì sao lần bấm thêm vừa rồi không
// được.
func (s *Site) showLibraryRule(w http.ResponseWriter, r *http.Request, who auth.Principal, id string, status int,
	notice string,
) {
	rule, err := s.rules.LibraryGet(r.Context(), id)
	if err != nil {
		s.libraryFailed(w, r, who, err)
		return
	}
	data := libraryRuleData{
		ID: rule.RuleID, Severity: libraryLevel(rule.Severity), LogSource: rule.LogSource,
		Technique: strings.Join(rule.Technique, ", "), Author: rule.Author, Reference: rule.Reference,
		License: rule.License, LicenseURL: rule.LicenseURL, Source: rule.Source, Notes: rule.Notes,
		Verified: rule.Verified, Unchecked: rule.Unchecked, Added: rule.Added,
		CanAdd: who.Allows(auth.RulesDraft), Notice: notice,
	}
	s.render(w, r, status, s.pages.libraryRule, view{Title: rule.Name, Who: who, Data: data})
}

// libraryAdd là POST /library/{id}: thêm đúng luật đó vào bộ luật ở chế độ nháp rồi chuyển tới trang của nó. Form không
// mang gì ngoài địa chỉ, nên không có cách gửi một danh sách mã.
func (s *Site) libraryAdd(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không thêm được") {
		return
	}
	id := r.PathValue("id")
	change, err := s.rules.LibraryAdd(r.Context(), actor(w, r, who), id)
	if err == nil {
		http.Redirect(w, r, "/rules/"+change.RuleID+"?added=1", http.StatusSeeOther) //nolint:gosec // G710: mã luật đã qua phép kiểm của tệp luật
		return
	}
	refused := refusal(err)
	switch {
	case refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound:
		s.libraryFailed(w, r, who, err)
	case refused.Status() == http.StatusConflict:
		s.showLibraryRule(w, r, who, id, refused.Status(),
			"Chưa thêm: bộ luật đã có mã này (kể cả luật đã gỡ), hay đã đủ số luật cho phép.")
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		s.showLibraryRule(w, r, who, id, refused.Status(), unavailable(err))
	default:
		s.showLibraryRule(w, r, who, id, refused.Status(), "Chưa thêm: "+refused.Detail())
	}
}
