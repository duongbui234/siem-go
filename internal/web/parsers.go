package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang parser (LLD 11 mục 3.11): /parsers liệt kê cùng kết quả sáu cổng, /parsers/{id} xem tệp và mẫu, thử vài dòng log
// rồi mới lưu. Quyền, phạm vi nguồn, kiểm toán và lời từ chối là của api.ParserDesk. Sự kiện thử ra là chữ lấy từ dòng
// log, chỉ hiện dạng chữ qua html/template (T-04).

// maxParserForm là trần thân form parser: tệp 64 KiB, mẫu 256 KiB và dòng thử 64 KiB, mã hoá kiểu form dài gấp ba.
const maxParserForm = 2 << 20

// Parsers là việc trên parser mà trang cần. *api.ParserDesk cài nó. Mọi lỗi trả về là *api.Refused.
type Parsers interface {
	List(ctx context.Context, by api.Caller) ([]api.ParserInfo, error)
	Get(ctx context.Context, by api.Caller, name string) (api.ParserDetail, error)
	Try(ctx context.Context, by api.Caller, in api.ParserInput) (api.ParserTrial, error)
	Add(ctx context.Context, by api.Caller, source, samples string) (api.ParserInfo, error)
	Update(ctx context.Context, by api.Caller, name, source, samples string) (api.ParserInfo, error)
}

// parserListData là dữ liệu của trang /parsers.
type parserListData struct {
	Rows []parserRow
}

// parserRow là một parser trong danh sách.
type parserRow struct {
	Name, Version, Origin, Updated, Gates string
	Bad                                   bool // có cổng hỏng
}

// parserData là dữ liệu của trang một parser, gồm cả trang viết parser mới.
type parserData struct {
	Done, Notice string
	Name         string // rỗng ở trang viết mới
	Shipped      bool   // đi kèm siem-go: chỉ lưu được thành parser mang id khác
	// Source, Samples, Lines, Timezone là chữ của bốn ô. Sau một lần gửi, chúng mang slot của typed chứ không mang chữ.
	Source, Samples, Lines, Timezone string
	Gates                            []api.ParserGate
	Trials                           []api.TrialResult
	SaveAction, SaveLabel            string
}

// parserForm là chữ người dùng gửi từ trang parser.
type parserForm struct {
	name, source, samples, lines, timezone string
}

// echoes đặt slot của typed vào các ô của data và trả chúng cho render, để chữ vừa gõ còn nguyên từng byte.
func (f parserForm) echoes(data *parserData) []typed {
	out := []typed{newTyped(f.source), newTyped(f.samples), newTyped(f.lines), newTyped(f.timezone)}
	data.Source, data.Samples, data.Lines, data.Timezone = out[0].slot, out[1].slot, out[2].slot, out[3].slot
	return out
}

// postedParser đọc các ô của form parser.
func postedParser(r *http.Request) parserForm {
	return parserForm{
		name: r.PostForm.Get("name"), source: r.PostForm.Get("source"), samples: r.PostForm.Get("samples"),
		lines: r.PostForm.Get("lines"), timezone: r.PostForm.Get("timezone"),
	}
}

// saveTarget đặt nút lưu theo trang đang đứng: parser của người vận hành thì thêm bản mới, còn lại là thêm parser.
func (d *parserData) saveTarget() {
	switch {
	case d.Name != "" && !d.Shipped:
		d.SaveAction, d.SaveLabel = "/parsers/"+url.PathEscape(d.Name), "Lưu bản mới"
	case d.Shipped:
		d.SaveAction, d.SaveLabel = "/parsers", "Lưu thành parser mới (đổi id trong tệp trước)"
	default:
		d.SaveAction, d.SaveLabel = "/parsers", "Thêm parser"
	}
}

// parserList là GET /parsers.
func (s *Site) parserList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	list, err := s.parsers.List(r.Context(), actor(w, r, who))
	if err != nil {
		s.parserFailed(w, r, who, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := parserListData{Rows: make([]parserRow, len(list))}
	for i, p := range list {
		row := parserRow{Name: p.Name, Version: p.Version, Origin: "đi kèm", Updated: "", Gates: "không có tệp"}
		if !p.Shipped {
			row.Origin, row.Updated = "bản "+strconv.Itoa(p.Revision), localtime.Format(p.UpdatedAt, zone)
		}
		if len(p.Gates) > 0 {
			row.Gates, row.Bad = fmt.Sprintf("%d/%d", p.Passed(), len(p.Gates)), p.Passed() != len(p.Gates)
		}
		data.Rows[i] = row
	}
	s.render(w, r, http.StatusOK, s.pages.parsers, view{Title: "Parser", Who: who, Data: data})
}

// parserNew là GET /new-parser.
func (s *Site) parserNew(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	data := parserData{}
	data.saveTarget()
	s.render(w, r, http.StatusOK, s.pages.parser, view{Title: "Viết parser mới", Who: who, Data: data})
}

// parserPage là GET /parsers/{id}.
func (s *Site) parserPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	detail, err := s.parsers.Get(r.Context(), actor(w, r, who), r.PathValue("id"))
	if err != nil {
		s.parserFailed(w, r, who, err)
		return
	}
	data := parserData{
		Name: detail.Name, Shipped: detail.Shipped, Source: detail.Source, Samples: detail.Samples, Gates: detail.Gates,
	}
	if r.URL.Query().Has("saved") {
		data.Done = "Đã lưu. normalizer dùng bản này trong khoảng 10 giây."
	}
	data.saveTarget()
	s.render(w, r, http.StatusOK, s.pages.parser, view{Title: "Parser " + detail.Name, Who: who, Data: data})
}

// parserTry là POST /parser-try: chạy sáu cổng và thử các dòng, không lưu gì. Đường riêng chứ không nằm dưới /parsers/,
// vì "try" là một id parser hợp lệ.
func (s *Site) parserTry(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxParserForm, "Không thử được") {
		return
	}
	form := postedParser(r)
	trial, err := s.parsers.Try(r.Context(), actor(w, r, who), api.ParserInput{
		Source: form.source, Samples: form.samples, Lines: form.lines, Timezone: form.timezone,
	})
	if err != nil {
		s.parserRefused(w, r, who, form, "Chưa thử được: ", err)
		return
	}
	data := parserData{Name: form.name, Gates: trial.Gates, Trials: trial.Lines}
	s.showParserForm(w, r, who, http.StatusOK, form, data)
}

// parserAdd là POST /parsers: thêm một parser mới.
func (s *Site) parserAdd(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxParserForm, "Không lưu được") {
		return
	}
	form := postedParser(r)
	saved, err := s.parsers.Add(r.Context(), actor(w, r, who), form.source, form.samples)
	if err != nil {
		s.parserRefused(w, r, who, form, "Chưa lưu: ", err)
		return
	}
	http.Redirect(w, r, "/parsers/"+url.PathEscape(saved.Name)+"?saved=1", http.StatusSeeOther)
}

// parserSave là POST /parsers/{id}: thêm một bản mới cho parser đã có.
func (s *Site) parserSave(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxParserForm, "Không lưu được") {
		return
	}
	form := postedParser(r)
	form.name = r.PathValue("id")
	saved, err := s.parsers.Update(r.Context(), actor(w, r, who), form.name, form.source, form.samples)
	if err != nil {
		s.parserRefused(w, r, who, form, "Chưa lưu: ", err)
		return
	}
	http.Redirect(w, r, "/parsers/"+url.PathEscape(saved.Name)+"?saved=1", http.StatusSeeOther)
}

// parserRefused trả lại trang đang viết với lời từ chối, giữ nguyên chữ đã gõ. Lời từ chối không thuộc loại sửa rồi gửi
// lại được (quyền, không có) thì thành trang riêng.
func (s *Site) parserRefused(w http.ResponseWriter, r *http.Request, who auth.Principal, form parserForm, prefix string,
	err error,
) {
	refused := refusal(err)
	switch {
	case refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound:
		s.parserFailed(w, r, who, err)
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		s.showParserForm(w, r, who, refused.Status(), form, parserData{Name: form.name, Notice: unavailable(err)})
	default:
		s.showParserForm(w, r, who, refused.Status(), form, parserData{Name: form.name, Notice: prefix + refused.Detail()})
	}
}

// showParserForm trả trang viết parser sau một lần gửi: chữ đã gõ đi qua typed, data mang phần kết quả hay lời báo. Trang
// đang đứng là của parser đi kèm hay không thì hỏi lại, để nút lưu đúng.
func (s *Site) showParserForm(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, form parserForm,
	data parserData,
) {
	title := "Viết parser mới"
	if data.Name != "" {
		title = "Parser " + data.Name
		// Không hỏi được thì coi như parser của người vận hành: lưu nhầm chỗ vẫn bị bàn làm việc từ chối.
		if detail, err := s.parsers.Get(r.Context(), actor(w, r, who), data.Name); err == nil {
			data.Shipped = detail.Shipped
		}
	}
	data.saveTarget()
	echoes := form.echoes(&data)
	s.render(w, r, status, s.pages.parser, view{Title: title, Who: who, Data: data}, echoes...)
}

// parserFailed là trang của một việc trên parser không làm được.
func (s *Site) parserFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	if refused := refusal(err); refused != nil && refused.Status() == http.StatusNotFound {
		s.render(w, r, http.StatusNotFound, s.pages.message, view{Title: "Không có", Who: who, Data: "Không có parser này."})
		return
	}
	s.ruleFailed(w, r, who, err)
}
