package web

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Trang tìm kiếm (LLD 08 mục 3.4). Mọi việc làm được bằng form và liên kết thường; script chỉ thêm thanh tiến độ tự
// chạy. Câu tìm, quyền trên nó và kiểm toán đều nằm ở gói search, cùng một chỗ với REST: trang chỉ đọc form và viết
// câu trả lời.

const (
	// maxSearchForm là trần thân form tìm: câu dài nhất 8 KiB, mà mã hoá kiểu form có thể dài gấp ba.
	maxSearchForm = 32 << 10
	// recentShown là số câu gần đây hiện ở trang tìm.
	recentShown = 10
	// localInput là dạng giá trị của ô datetime-local, đến giây.
	localInput = "2006-01-02T15:04:05"
	// eventTime là dạng in giờ của một sự kiện trong bảng: đủ năm và mili giây, vì người đọc xếp thứ tự sự kiện theo
	// nó, và kèm độ lệch như mọi giờ trên web (ADR-0048).
	eventTime = "02/01/2006 15:04:05.000 -07:00"
)

// ranges là các khoảng giờ của form, theo thứ tự hiện. since rỗng là tự chọn hai mốc.
var ranges = []struct{ value, name, since string }{
	{"15m", "15 phút qua", "-15m"},
	{"1h", "1 giờ qua", "-1h"},
	{"24h", "24 giờ qua", "-24h"},
	{"7d", "7 ngày qua", "-7d"},
	{"30d", "30 ngày qua", "-30d"},
	{"custom", "Tự chọn, theo hai ô dưới", ""},
}

// Câu nói cho một kết quả không còn đọc được.
const (
	expiredText = "Kết quả đã quá hạn giữ và đã bị xoá. Chạy lại để có kết quả mới."
	lostText    = "Kết quả không còn: kho dữ liệu vừa mất phần lưu tạm. Chạy lại."
)

// stateNames là tên tiếng Việt của trạng thái một câu.
var stateNames = map[search.State]string{
	search.Queued: "đang chờ", search.Running: "đang chạy", search.Done: "xong",
	search.Failed: "hỏng", search.Canceled: "đã huỷ", search.Expired: "hết hạn",
}

// failures nói vì sao một câu hỏng, theo mã lỗi của gói search. Mã không có ở đây thì trang chỉ nêu mã.
var failures = map[string]string{
	search.CodeStoreUnavailable: "Kho sự kiện đang không trả lời. Trang cảnh báo vẫn dùng được; thử lại sau.",
	search.CodeLimitRows:        "Câu đọc quá nhiều dòng. Thu hẹp khoảng giờ hoặc lọc chặt hơn.",
	search.CodeLimitTime:        "Câu chạy quá thời gian cho phép. Thu hẹp khoảng giờ hoặc lọc chặt hơn.",
	search.CodeLimitMemory:      "Câu cần quá nhiều bộ nhớ. Thu hẹp khoảng giờ hoặc gộp ít nhóm hơn.",
	search.CodeLimitGroups:      "Kết quả bị cắt vì quá nhiều nhóm hay giá trị nên không xếp hạng hay xoay bảng được. Thêm điều kiện, gom ít trường hơn, hoặc dùng top.",
	search.CodeLimitBuckets:     "Biểu đồ quá 10.000 ô thời gian. Dùng span lớn hơn hoặc thu hẹp khoảng giờ.",
	search.CodeAccessLost:       "Quyền của bạn đã đổi sau khi đặt câu, nên câu không được chạy.",
	search.CodeRunnerLost:       "Hai lần chạy câu này đều đứt giữa chừng. Chạy lại.",
	search.CodeInternal:         "siem-go gặp lỗi khi chạy câu này.",
}

// flagTexts giải thích từng cờ "chưa đủ"; trang in cả tên trần để tra được.
var flagTexts = map[string]string{
	query.FlagScannedRows: "đã đọc tới trần số dòng, còn sự kiện chưa được đọc",
	query.FlagStoredRows:  "đã giữ đủ số dòng cho phép, còn sự kiện khớp không hiện",
	query.FlagStoredBytes: "đã giữ đủ số byte cho phép, còn sự kiện khớp không hiện",
	query.FlagGroups:      "nhiều nhóm hơn trần nên chỉ giữ một phần, không phải các nhóm lớn nhất; muốn nhóm lớn nhất thì dùng top",
	query.FlagValues:      "values chỉ giữ 100 giá trị nhỏ nhất của mỗi nhóm",
	query.FlagSort:        "sort giữ 10.000 dòng đầu; nêu số dòng cần (sort 100 …) hay thêm điều kiện",

	query.FlagStringLength: "chữ một hàm sinh ra dài quá 8 KiB, đã bị cắt",

	query.FlagBacktestTime:  "hết thời gian thử: những ngày cũ hơn ngày đầu bảng chưa được thử",
	query.FlagBacktestCap:   "luật khớp quá nhiều hay một câu chạm trần kho: những ngày cũ hơn ngày đầu bảng chưa được thử",
	query.FlagBacktestLimit: "có cửa sổ quá trần, số của ngày đó là số tối thiểu",
}

// pathNames là tên in ra của "đường tính".
var pathNames = map[string]string{query.PathClickHouse: "ClickHouse", query.PathGo: "Go"}

// searchForm là nội dung của form tìm. Khi trả lại chữ người dùng vừa gõ, Query, From và To mang slot của typed chứ
// không mang chính chữ đó.
type searchForm struct {
	Query, From, To string
	Ranges          []rangeOption
}

// rangeOption là một mục của ô khoảng giờ.
type rangeOption struct {
	Value, Name string
	Selected    bool
}

// newSearchForm dựng form với khoảng span đang được chọn.
func newSearchForm(q, span, from, to string) searchForm {
	f := searchForm{Query: q, From: from, To: to}
	for _, r := range ranges {
		f.Ranges = append(f.Ranges, rangeOption{Value: r.value, Name: r.name, Selected: r.value == span})
	}
	return f
}

// searchInput là form tìm đã đọc, còn nguyên chữ người dùng gõ.
type searchInput struct{ query, span, from, to string }

// readSearchInput đọc form tìm. Trình duyệt gửi xuống dòng của ô chữ thành CRLF; đổi về LF để câu được cất, và chỗ
// sai được đếm, đúng như người viết thấy.
func readSearchInput(form url.Values) searchInput {
	return searchInput{
		query: strings.ReplaceAll(form.Get("q"), "\r\n", "\n"),
		span:  cmp.Or(form.Get("range"), "24h"),
		from:  form.Get("from"), to: form.Get("to"),
	}
}

// request đổi form thành yêu cầu cho gói search; không đổi được thì trả câu nói với người dùng. Hai ô giờ chỉ được
// đọc khi khoảng là tự chọn.
func (in searchInput) request(zone *time.Location) (search.Request, string) {
	for _, r := range ranges {
		if r.value != in.span {
			continue
		}
		if r.since != "" {
			return search.Request{Query: in.query, Earliest: r.since, Latest: "now"}, ""
		}
		from, okFrom := parseLocal(in.from, zone)
		to, okTo := parseLocal(in.to, zone)
		if !okFrom || !okTo {
			return search.Request{}, "Chọn đủ giờ bắt đầu và giờ kết thúc."
		}
		return search.Request{Query: in.query, Earliest: from.Format(time.RFC3339Nano), Latest: to.Format(time.RFC3339Nano)}, ""
	}
	return search.Request{}, "Khoảng giờ không có trong danh sách."
}

// parseLocal đọc giá trị một ô giờ: dạng của datetime-local (có hay không có giây) theo múi giờ zone, hay RFC 3339 đủ
// múi giờ cho liên kết viết sẵn. Kết quả ở múi giờ zone.
func parseLocal(s string, zone *time.Location) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02T15:04", localInput} {
		if t, err := time.ParseInLocation(layout, s, zone); err == nil {
			return t, true
		}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t.In(zone), err == nil
}

// queryError là lỗi cú pháp đã cắt sẵn để tô: Before, Bad, After ghép lại là đúng câu đã gõ, trừ khi lỗi ở cuối câu
// thì Bad là một dấu thay chỗ.
type queryError struct {
	At                 int // ký tự thứ mấy, đếm từ 1
	Message            string
	Before, Bad, After string
}

// markError cắt câu q quanh chỗ lỗi e chỉ: cả chữ bắt đầu ở đó, hay đúng một ký tự nếu đó là dấu. Tô trong chính
// câu chứ không vẽ dấu ^ ở dòng dưới, vì câu dài bị ngắt dòng thì dấu đó trỏ nhầm.
func markError(q string, e *query.SyntaxError) queryError {
	pos := min(max(e.Pos, 0), len(q))
	for pos > 0 && pos < len(q) && !utf8.RuneStart(q[pos]) {
		pos--
	}
	end := pos
	for end < len(q) {
		r, n := utf8.DecodeRuneInString(q[end:])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && r != '_' && r != '.' {
			if end == pos {
				end += n
			}
			break
		}
		end += n
	}
	out := queryError{At: utf8.RuneCountInString(q[:pos]) + 1, Message: e.Msg, Before: q[:pos], Bad: q[pos:end], After: q[end:]}
	if e.Hint != "" {
		out.Message += " (" + e.Hint + ")"
	}
	if out.Bad == "" {
		out.Bad = "⟨hết câu⟩"
	}
	return out
}

// searchData là dữ liệu của trang tìm.
type searchData struct {
	Form   searchForm
	Notice string      // vì sao câu vừa gửi không đặt được
	Error  *queryError // khi lý do là câu viết sai
	Saved  []savedRow
	Recent []recentRow
}

// savedRow là một dòng của bảng câu đã lưu.
type savedRow struct{ ID, Name, Query, Href string }

// recentRow là một dòng của bảng câu gần đây.
type recentRow struct{ Href, Query, State, At string }

// lists điền hai danh sách của trang tìm. Lỗi là của PostgreSQL.
func (s *Site) lists(ctx context.Context, who auth.Principal, data *searchData) error {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	saved, err := s.searches.SavedSearches(ctx, who)
	if err != nil {
		return err
	}
	for _, x := range saved {
		data.Saved = append(data.Saved, savedRow{ID: x.ID.String(), Name: x.Name, Query: x.Query, Href: "/search?q=" + url.QueryEscape(x.Query)})
	}
	recent, err := s.searches.Recent(ctx, who, recentShown)
	if err != nil {
		return err
	}
	zone := localtime.Zone(who.TimeZone)
	for _, x := range recent {
		data.Recent = append(data.Recent, recentRow{
			Href: "/search/" + x.ID.String(), Query: x.Query, State: stateNames[x.State], At: localtime.Format(x.CreatedAt, zone),
		})
	}
	return nil
}

// searchPage là GET /search. q, from, to trong địa chỉ chỉ điền sẵn form: một địa chỉ người khác gửi không được tự đặt
// câu tìm dưới tên người mở nó.
func (s *Site) searchPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	q := r.URL.Query()
	zone := localtime.Zone(who.TimeZone)
	span, from, to := "24h", "", ""
	a, okFrom := parseLocal(q.Get("from"), zone)
	b, okTo := parseLocal(q.Get("to"), zone)
	if okFrom && okTo {
		span, from, to = "custom", a.Format(localInput), b.Format(localInput)
	}
	data := searchData{Form: newSearchForm(q.Get("q"), span, from, to)}
	if err := s.lists(r.Context(), who, &data); err != nil {
		s.failed(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, s.pages.search, view{Title: "Tìm kiếm", Who: who, Data: data})
}

// searchCreate là POST /search: đặt câu rồi chuyển tới trang của nó, để tải lại trang không đặt thêm câu. Không đặt
// được thì trả lại trang tìm với nguyên chữ đã gõ và lý do.
func (s *Site) searchCreate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxSearchForm, "Không tìm được") {
		return
	}
	if r.PostForm.Has("alert") {
		s.searchAlert(w, r, who, r.PostForm.Get("alert"))
		return
	}
	in := readSearchInput(r.PostForm)
	req, problem := in.request(localtime.Zone(who.TimeZone))
	if problem != "" {
		s.refusedSearch(w, r, who, in, http.StatusBadRequest, searchData{Notice: problem})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	job, err := s.searches.Create(ctx, who, req, searchOrigin(w, r))
	var syntax *query.SyntaxError
	var badTime *search.TimeError
	switch {
	case err == nil:
		http.Redirect(w, r, "/search/"+job.ID.String(), http.StatusSeeOther)
	case errors.Is(err, search.ErrLookupAccess):
		s.refusedSearch(w, r, who, in, http.StatusForbidden,
			searchData{Notice: "Cần quyền xem luật để dùng lookup hay inputlookup."})
	case errors.Is(err, query.ErrNeedAllSources):
		s.refusedSearch(w, r, who, in, http.StatusForbidden,
			searchData{Notice: "Cần quyền đọc mọi nguồn log để dùng lookup first_seen_…: lịch sử đó gom từ tất cả các nguồn."})
	case errors.As(err, &syntax):
		e := markError(in.query, syntax)
		s.refusedSearch(w, r, who, in, http.StatusBadRequest, searchData{Error: &e})
	case errors.Is(err, search.ErrBadRange) || errors.As(err, &badTime):
		s.refusedSearch(w, r, who, in, http.StatusBadRequest, searchData{Notice: "Giờ bắt đầu phải trước giờ kết thúc."})
	case errors.Is(err, search.ErrQueueFull):
		w.Header().Set("Retry-After", retryAfter)
		s.refusedSearch(w, r, who, in, http.StatusTooManyRequests,
			searchData{Notice: "Có quá nhiều câu đang chờ chạy. Thử lại sau vài giây."})
	default:
		if r.Context().Err() != nil {
			return
		}
		s.log.WarnContext(r.Context(), "web request failed", logging.KeyRequestID, w.Header().Get("X-Request-Id"),
			logging.KeyError, err)
		w.Header().Set("Retry-After", retryAfter)
		s.refusedSearch(w, r, who, in, http.StatusServiceUnavailable, searchData{Notice: unavailable(err)})
	}
}

// refusedSearch trả lại trang tìm sau một câu không đặt được. Chữ trong ba ô là chữ vừa gõ, đi nguyên qua typed: lọc ở
// đây thì sửa rồi gửi lại sẽ tìm một câu khác câu đã gõ. Hai danh sách đọc không được thì để trống, lý do chính đã ở
// data.
func (s *Site) refusedSearch(w http.ResponseWriter, r *http.Request, who auth.Principal, in searchInput, status int,
	data searchData,
) {
	q, from, to := newTyped(in.query), newTyped(in.from), newTyped(in.to)
	data.Form = newSearchForm(q.slot, in.span, from.slot, to.slot)
	_ = s.lists(r.Context(), who, &data)
	s.render(w, r, status, s.pages.search, view{Title: "Tìm kiếm", Who: who, Data: data}, q, from, to)
}

// resultData là dữ liệu của trang một câu tìm.
type resultData struct {
	Geo               bool // câu đọc trường GeoIP, nên trang ghi công nguồn của nó
	ID, State, Window string
	Notice            string // vì sao việc vừa làm không được
	Warnings          []string
	Lookups           []query.TableUse // bảng tra câu đã đọc, kèm số bản
	Saved             bool             // vừa lưu câu này
	Name              string           // tên vừa gõ cho câu lưu, là slot của typed

	Pending     bool // đang chờ hay đang chạy
	Canceling   bool // đã bấm huỷ, chờ câu dừng
	Events      string
	Read, Total int64

	Gone, Detail string // vì sao không có bảng, và chữ lỗi của máy chủ

	Done              bool // có bảng kết quả
	Path              string
	Partial           []flagRow
	Columns           []string
	Rows              [][]resultCell
	First, Prev, Next string

	Form searchForm // để sửa rồi chạy lại
}

// resultCell là một ô của bảng kết quả; Href khác rỗng ở ô giờ của một sự kiện (dẫn tới trang của nó) và ở ô máy,
// người, địa chỉ (dẫn tới hồ sơ).
type resultCell struct{ Text, Href string }

// flagRow là một cờ "chưa đủ": tên trần và nghĩa của nó.
type flagRow struct{ Name, Why string }

// searchOrigin là nơi yêu cầu đến, theo kiểu gói search ghi kiểm toán.
func searchOrigin(w http.ResponseWriter, r *http.Request) search.Origin {
	o := origin(w, r)
	return search.Origin{ClientIP: o.ClientIP, RequestID: o.RequestID}
}

// parseID đọc mã câu tìm hay câu lưu ở dạng 36 ký tự; các dạng khác mà uuid.Parse nhận bị từ chối, như REST.
func parseID(s string) (uuid.UUID, bool) {
	id, err := uuid.Parse(s)
	return id, err == nil && len(s) == 36
}

// noSearch là trang 404 của câu tìm: không có, của người khác, hay không còn được xem đều nói như nhau.
func (s *Site) noSearch(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusNotFound, s.pages.message,
		view{Title: "Không có", Who: who, Data: "Không có câu tìm hay trang kết quả này."})
}

// searchResult là GET /search/{id}. ?cursor= là số trang kết quả; nó không ký vì gói search kiểm quyền ở mọi lần đọc,
// sửa tay chỉ đổi được trang của chính câu mình được xem.
func (s *Site) searchResult(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.noSearch(w, r, who)
		return
	}
	q := r.URL.Query()
	var page uint64
	if q.Has("cursor") {
		var err error
		if page, err = strconv.ParseUint(q.Get("cursor"), 10, 31); err != nil {
			s.render(w, r, http.StatusBadRequest, s.pages.message,
				view{Title: "Địa chỉ không đúng", Who: who, Data: "Không có trang kết quả nào ứng với địa chỉ này."})
			return
		}
	}
	s.showResult(w, r, who, id, int(page), http.StatusOK, resultData{Saved: q.Has("saved")})
}

// showResult đọc câu id cùng trang kết quả page rồi trả trang với mã status. data mang sẵn phần thuộc về việc vừa
// làm (lời nhắn, tên vừa gõ); echoes là chữ mà data chỉ mang slot.
func (s *Site) showResult(w http.ResponseWriter, r *http.Request, who auth.Principal, id uuid.UUID, page, status int,
	data resultData, echoes ...typed,
) {
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	job, err := s.searches.Get(ctx, who, id)
	switch {
	case errors.Is(err, search.ErrNotFound):
		s.noSearch(w, r, who)
		return
	case err != nil:
		s.failed(w, r, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data.ID, data.State, data.Warnings = job.ID.String(), stateNames[job.State], job.Warnings
	data.Lookups = job.Lookups
	data.Window = localtime.Format(job.Earliest, zone) + " – " + localtime.Format(job.Latest, zone)
	// Form chạy lại mang đúng khoảng của câu. Ô giờ chỉ tới giây, nên mốc cuối làm tròn lên để không mất dòng nào.
	data.Form = newSearchForm(job.Query, "custom", job.Earliest.In(zone).Format(localInput),
		job.Latest.Add(time.Second-time.Nanosecond).Truncate(time.Second).In(zone).Format(localInput))
	switch job.State {
	case search.Queued, search.Running:
		if job.Canceling {
			data.Canceling, data.State = true, "đang huỷ"
		}
		data.Pending, data.Read, data.Total = true, job.RowsRead, job.RowsTotal
		data.Events = "/v1/searches/" + data.ID + "/events"
	case search.Failed:
		data.Gone = cmp.Or(failures[job.ErrorCode], "Câu hỏng.") + " (mã " + job.ErrorCode + ")"
		data.Detail = job.ErrorText
	case search.Canceled:
		data.Gone = "Câu này đã huỷ."
	case search.Expired:
		data.Gone = expiredText
	case search.Done:
		p, err := s.searches.Page(ctx, who, id, page)
		switch {
		case errors.Is(err, search.ErrExpired):
			data.Gone = expiredText
		case errors.Is(err, search.ErrResultLost):
			data.Gone = lostText
		case errors.Is(err, search.ErrNotFound):
			s.noSearch(w, r, who)
			return
		case err != nil:
			s.failed(w, r, err)
			return
		default:
			data.fill(p, page, zone, linksEvents(job.Query))
			data.Geo = readsGeo(job.Query)
		}
	}
	s.render(w, r, status, s.pages.result, view{Title: "Kết quả tìm", Who: who, Data: data}, echoes...)
}

// fill đưa trang kết quả thứ page vào data, cùng các liên kết lật trang. Giờ sự kiện đổi sang múi giờ zone.
func (d *resultData) fill(p search.Page, page int, zone *time.Location, linkEvents bool) {
	d.Done, d.Columns, d.Rows = true, p.Columns, resultRows(p.Columns, p.Rows, zone, linkEvents)
	d.Path = cmp.Or(pathNames[p.Path], p.Path)
	for _, flag := range p.Partial {
		d.Partial = append(d.Partial, flagRow{Name: flag, Why: flagTexts[flag]})
	}
	at := func(n int) string { return "/search/" + d.ID + "?cursor=" + strconv.Itoa(n) }
	if page > 0 {
		d.Prev = at(page - 1)
	}
	if page > 1 {
		d.First = at(0)
	}
	if p.Next > 0 {
		d.Next = at(p.Next)
	}
}

// readsGeo báo câu q đọc dữ liệu GeoIP, để trang kết quả ghi công nguồn của nó. Câu không đọc được thì không.
func readsGeo(q string) bool {
	plan, err := query.Compile(q)
	return err == nil && plan.ReadsGeo()
}

// linksEvents báo bảng của câu q là danh sách sự kiện với giờ thật (query.Plan.ListsEvents). Câu không đọc được thì
// không: thà thiếu liên kết hơn là dẫn tới trang "không có".
func linksEvents(q string) bool {
	plan, err := query.Compile(q)
	return err == nil && plan.ListsEvents()
}

// resultRows đổi các dòng kết quả thành ô của bảng. Ô của cột có hồ sơ thì dẫn tới hồ sơ. Cột "time" in theo múi giờ
// zone: kết quả cất giờ ở UTC (REST và siemctl đọc đúng chuỗi đó), chỉ trang đổi. Khi linkEvents và bảng có cả cột
// "event_id" thì ô giờ dẫn tới trang của sự kiện, địa chỉ mang đúng chuỗi giờ đã cất. Ô không đọc được thành giờ thì giữ
// nguyên và không có liên kết.
func resultRows(columns []string, rows [][]string, zone *time.Location, linkEvents bool) [][]resultCell {
	at, id := slices.Index(columns, "time"), slices.Index(columns, "event_id")
	if !linkEvents {
		id = -1
	}
	out := make([][]resultCell, len(rows))
	for i, row := range rows {
		out[i] = make([]resultCell, len(row))
		for j, v := range row {
			out[i][j].Text = v
			if j < len(columns) {
				out[i][j].Href = profileLink(columns[j], v)
			}
		}
		if at < 0 || at >= len(row) {
			continue
		}
		if t, err := time.Parse(time.RFC3339Nano, row[at]); err == nil {
			out[i][at].Text = t.In(zone).Format(eventTime)
		}
		if id >= 0 && id < len(row) {
			out[i][at].Href = eventLink(row[id], row[at])
		}
	}
	return out
}

// searchCancel là POST /search/{id}/cancel: huỷ rồi về trang của câu.
func (s *Site) searchCancel(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		s.noSearch(w, r, who)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	switch err := s.searches.Cancel(ctx, who, id, searchOrigin(w, r)); {
	case err == nil:
		http.Redirect(w, r, "/search/"+id.String(), http.StatusSeeOther) //nolint:gosec // G710: id là UUID đã đọc rồi in lại, không chứa gì khác
	case errors.Is(err, search.ErrNotFound):
		s.noSearch(w, r, who)
	default:
		s.failed(w, r, err)
	}
}

// searchSave là POST /saved-searches. Form chỉ mang mã câu và tên: câu được lưu đọc lại từ kho, nên trang không phải
// gửi chữ của câu đi một vòng qua trình duyệt.
func (s *Site) searchSave(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không lưu được") {
		return
	}
	id, ok := parseID(r.PostForm.Get("search"))
	if !ok {
		s.noSearch(w, r, who)
		return
	}
	name := r.PostForm.Get("name")
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	job, err := s.searches.Get(ctx, who, id)
	if err == nil {
		_, err = s.searches.Save(ctx, who, name, job.Query, searchOrigin(w, r))
	}
	status, notice := http.StatusConflict, ""
	switch {
	case err == nil:
		http.Redirect(w, r, "/search/"+id.String()+"?saved=1", http.StatusSeeOther) //nolint:gosec // G710: id là UUID đã đọc rồi in lại, không chứa gì khác
		return
	case errors.Is(err, search.ErrNotFound):
		s.noSearch(w, r, who)
		return
	case errors.Is(err, search.ErrSavedName):
		status, notice = http.StatusBadRequest, "Tên phải dài 1 đến 128 byte và không có ký tự điều khiển."
	case errors.Is(err, search.ErrNameTaken):
		notice = "Bạn đã có câu lưu tên này."
	case errors.Is(err, search.ErrSavedFull):
		notice = "Bạn đã lưu đủ số câu lưu cho phép; xoá bớt ở trang tìm kiếm."
	default:
		s.failed(w, r, err)
		return
	}
	echo := newTyped(name)
	s.showResult(w, r, who, id, 0, status, resultData{Notice: notice, Name: echo.slot}, echo)
}

// searchUnsave là POST /saved-searches/{id}/delete: xoá một câu đã lưu của mình.
func (s *Site) searchUnsave(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	missing := func() {
		s.render(w, r, http.StatusNotFound, s.pages.message, view{Title: "Không có", Who: who, Data: "Không có câu lưu này."})
	}
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		missing()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	switch err := s.searches.Unsave(ctx, who, id, searchOrigin(w, r)); {
	case err == nil:
		http.Redirect(w, r, "/search", http.StatusSeeOther)
	case errors.Is(err, search.ErrNotFound):
		missing()
	default:
		s.failed(w, r, err)
	}
}
