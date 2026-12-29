package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Từ cảnh báo tới log gốc (LLD 08 mục 3.10): nút "Xem sự kiện" đặt một câu tìm dựng từ luật của cảnh báo, và
// GET /events/{id} hiện một sự kiện đủ mọi trường. Cả hai đi qua gói search, nên dùng đúng quyền và kiểm toán của câu
// tìm người dùng tự gõ.

// eventIDRe là dạng của mã sự kiện: 16 byte viết hex chữ thường.
var eventIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// maxFilterLink là độ dài câu tối đa của một liên kết "lọc theo giá trị này". Câu dài hơn vẫn chạy được, nhưng một
// địa chỉ vài chục KiB thì không ai dùng, và một dòng log 64 KiB sẽ làm trang phình gấp ba.
const maxFilterLink = 2 << 10

// sourceAuthAddress là giá trị cột source_auth của sự kiện nhận qua syslog không mã hoá (gói sink/row).
const sourceAuthAddress = "address"

// noQuery là câu nói khi không dựng được câu tìm từ một cảnh báo.
const noQuery = "Không dựng được câu tìm từ luật của cảnh báo này. Chép câu truy vấn ở mục Tự tra lại để tra."

// covered trả quãng [from, to) mà số trên cảnh báo a được đếm: cửa sổ tạo ra nó, nới theo sự kiện đầu và cuối khi nó đã
// nhập thêm cửa sổ (thời gian nguội). Chỉ tra cửa sổ đầu thì ra ít hơn số trên trang. to không tính đầu cuối, nên làm
// tròn lên tới giây sau sự kiện cuối; from làm tròn xuống giây.
func covered(a alert.Alert) (from, to time.Time) {
	from, to = a.WindowStart, a.WindowEnd
	if !a.FirstEventTime.IsZero() && a.FirstEventTime.Before(from) {
		from = a.FirstEventTime.Truncate(time.Second)
	}
	if !a.LastEventTime.Before(to) {
		to = a.LastEventTime.Truncate(time.Second).Add(time.Second)
	}
	return from, to
}

// eventsQuery dựng câu tìm lại đúng những sự kiện của cảnh báo a: bộ lọc của luật, từng thực thể, đúng quãng covered, hai
// mốc viết theo múi zone. notes nói chỗ nào câu ra NHIỀU hơn số trên cảnh báo; không chỗ nào làm câu ra ít hơn.
//
// Giá trị thực thể trong cảnh báo đã được làm sạch và có thể đã cắt (alert.storable), nên không phải lúc nào cũng so
// bằng được: byte hỏng đã thành U+FFFD thì bỏ điều kiện đó, giá trị bị cắt thì so phần đầu. Lỗi khi luật không còn
// biên dịch được hay câu quá dài.
func eventsQuery(a alert.Alert, zone *time.Location) (q string, notes []string, err error) {
	var conds []query.Condition
	folded := false
	for _, e := range a.Entity {
		if strings.ContainsRune(e.Value, utf8.RuneError) {
			notes = append(notes, "Giá trị của "+e.Name+" có byte không đọc được, nên câu tìm bỏ điều kiện đó và ra nhiều hơn.")
			continue
		}
		c := query.Condition{Field: e.Name, Value: e.Value}
		if a.EntityTruncated && alert.MayBeCut(e.Value) {
			c.Prefix = true
			notes = append(notes, "Giá trị của "+e.Name+" đã bị cắt, nên câu tìm chỉ so phần đầu.")
		}
		// Luật gom theo từng byte, còn phép "=" gập A–Z (ADR-0017): "Root" và "root" là hai cảnh báo nhưng một câu.
		folded = folded || query.KindOf(e.Name) == query.KindString && strings.ContainsFunc(e.Value, isASCIILetter)
		// Cũng vì vậy với giá trị trông như số trong một cột chữ.
		if !c.Prefix && query.KindOf(e.Name) == query.KindString && query.ComparesAsNumber(e.Value) {
			notes = append(notes, "Giá trị của "+e.Name+" là một số và câu tìm so theo số, nên cách viết khác của số đó (như thêm số 0 ở đầu) cũng hiện.")
		}
		conds = append(conds, c)
	}
	if folded {
		notes = append(notes, "Câu tìm không phân biệt hoa thường, nên tên chỉ khác hoa thường cũng hiện.")
	}
	from, to := covered(a)
	q, err = query.Narrow(a.RuleQuery, conds, from.In(zone), to.In(zone))
	return q, notes, err
}

// isASCIILetter báo r là chữ A–Z hay a–z, đúng tập mà phép "=" gập.
func isASCIILetter(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' }

// searchAlert là POST /search kèm trường "alert": đặt câu tìm của cảnh báo id rồi chuyển tới trang của nó. Trình duyệt
// chỉ gửi mã; câu được dựng từ cảnh báo đọc lại từ kho, nên chữ của kẻ tấn công không đi một vòng qua form (bộ lọc ký
// tự giấu mặt của trang sẽ đổi nó thành chữ khác). Người phải xem được cảnh báo đó thì mới dựng được câu.
func (s *Site) searchAlert(w http.ResponseWriter, r *http.Request, who auth.Principal, id string) {
	if !alertIDRe.MatchString(id) || !who.Allows(auth.AlertsRead) {
		s.noAlert(w, r, who)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	a, err := s.alerts.Get(ctx, who.Scope, id)
	switch {
	case errors.Is(err, alert.ErrNotFound):
		s.noAlert(w, r, who)
		return
	case err != nil:
		s.failed(w, r, err)
		return
	}
	// say trả trang chỉ có một câu nói, khi không đặt được câu tìm.
	say := func(status int, text string) {
		s.render(w, r, status, s.pages.message, view{Title: "Không tìm được", Who: who, Data: text})
	}
	q, _, err := eventsQuery(a, localtime.Zone(who.TimeZone))
	if err != nil {
		say(http.StatusConflict, noQuery)
		return
	}
	job, err := s.searches.Create(ctx, who, search.Request{Query: q}, searchOrigin(w, r))
	switch {
	case err == nil:
		http.Redirect(w, r, "/search/"+job.ID.String(), http.StatusSeeOther)
	case errors.Is(err, search.ErrQueueFull):
		w.Header().Set("Retry-After", retryAfter)
		say(http.StatusTooManyRequests, "Có quá nhiều câu đang chờ chạy. Thử lại sau vài giây.")
	default:
		s.failed(w, r, err)
	}
}

// eventData là dữ liệu của trang một sự kiện. Mọi chữ đều do người gửi log đặt được.
type eventData struct {
	Time     string
	Fields   []eventField // trường đã chuẩn hoá có giá trị
	Others   []eventField // cột chỉ để xem
	Geo      bool         // sự kiện mang dữ liệu GeoIP, nên trang ghi công nguồn của nó
	Raw      *eventValue  // log gốc; nil khi rỗng
	Unmapped []eventField
	BadJSON  string // unmapped_json khi không đọc được thành đối tượng
	Weak     bool   // nguồn được gán theo địa chỉ gửi (source_auth = address): danh tính yếu
}

// eventField là một trường cùng các giá trị của nó (trường danh sách có nhiều).
type eventField struct {
	Name   string
	Values []eventValue
}

// eventValue là một giá trị: chữ để xem, và liên kết lọc theo nó khi viết được.
type eventValue struct{ Text, Href string }

// eventPage là GET /events/{id}?time=…. Địa chỉ phải mang giờ của sự kiện để kho không quét mọi ngày; thiếu hay sai là
// 400. Không có, sai dạng mã hay ngoài phạm vi là cùng một trang 404.
func (s *Site) eventPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	// say trả trang chỉ có một câu nói.
	say := func(status int, title, text string) {
		s.render(w, r, status, s.pages.message, view{Title: title, Who: who, Data: text})
	}
	id := r.PathValue("id")
	at, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("time"))
	if !eventIDRe.MatchString(id) {
		say(http.StatusNotFound, "Không có", "Không có sự kiện này.")
		return
	}
	if err != nil {
		say(http.StatusBadRequest, "Địa chỉ không đúng", "Địa chỉ của một sự kiện phải mang giờ của nó.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rec, err := s.searches.Event(ctx, who, at, id)
	switch {
	case errors.Is(err, search.ErrNoEvent):
		say(http.StatusNotFound, "Không có", "Không có sự kiện này.")
	case err != nil:
		s.failed(w, r, err)
	default:
		data := eventDetail(rec, localtime.Zone(who.TimeZone))
		s.render(w, r, http.StatusOK, s.pages.event, view{Title: "Sự kiện", Who: who, Data: data})
	}
}

// eventDetail đổi một sự kiện thành dữ liệu của trang, giờ theo múi zone.
func eventDetail(rec query.Record, zone *time.Location) eventData {
	d := eventData{Time: rec.Row.Time.In(zone).Format(eventTime)}
	values := &rec.Row.Values
	for _, f := range query.Fields() {
		switch {
		case values[f] == "":
		case f == query.FieldRawData:
			v := showValue(f.String(), values[f])
			d.Raw = &v
		default:
			d.Fields = append(d.Fields, oneValue(f.String(), showValue(f.String(), values[f])))
		}
	}
	// dns_query không gọi tên được trong câu (ioc đọc nó), nên chỉ hiện.
	if v := values[query.FieldDNSQuery]; v != "" {
		d.Fields = append(d.Fields, oneValue("dns_query", eventValue{Text: printable(v)}))
	}
	for _, t := range []struct {
		name string
		at   time.Time
	}{{"received_at", rec.ReceivedAt}, {"ingest_time", rec.IngestedAt}} {
		if !t.at.IsZero() {
			d.Others = append(d.Others, oneValue(t.name, eventValue{Text: t.at.In(zone).Format(eventTime)}))
		}
	}
	for _, c := range rec.Others {
		d.Weak = d.Weak || c.Name == "source_auth" && c.Value == sourceAuthAddress
		d.Geo = d.Geo || c.Name == "geo_version" && c.Value != ""
		if c.Value != "" {
			d.Others = append(d.Others, oneValue(c.Name, eventValue{Text: printable(c.Value)}))
		}
	}
	raw := values[query.FieldUnmapped]
	keys, ok := query.UnmappedKeys(raw)
	if !ok {
		d.BadJSON = printable(raw)
	}
	for _, k := range keys {
		f := eventField{Name: printable(k.Key)}
		for _, v := range k.Values {
			f.Values = append(f.Values, showValue("unmapped."+k.Key, v))
		}
		if k.Values == nil {
			f.Values = []eventValue{{Text: printable(k.JSON)}}
		}
		d.Unmapped = append(d.Unmapped, f)
	}
	return d
}

// oneValue dựng một trường chỉ có một giá trị.
func oneValue(name string, v eventValue) eventField {
	return eventField{Name: name, Values: []eventValue{v}}
}

// showValue dựng chữ và liên kết lọc của giá trị value của trường name. Liên kết chỉ điền sẵn ô câu ở /search, người
// bấm tự chạy.
//
// Giá trị có ký tự giấu mặt hay byte hỏng thì không có liên kết: ô câu đổi chúng thành dấu ⟨…⟩, nên câu chạy từ đó
// sẽ tìm một chuỗi khác và ra trống, tệ hơn là không có liên kết.
func showValue(name, value string) eventValue {
	out := eventValue{Text: printable(value)}
	if !utf8.ValidString(value) || strings.ContainsFunc(value, hidden) {
		return out
	}
	if q, ok := query.Equals(name, value); ok && len(q) <= maxFilterLink {
		out.Href = "/search?q=" + url.QueryEscape(q)
	}
	return out
}

// printable đổi mỗi byte không thuộc một ký tự UTF-8 thành ⟨\xNN⟩, để người điều tra thấy đúng byte nào đã đến, và
// NUL thành ⟨U+0000⟩ (html/template tự đổi NUL thành U+FFFD trước khi bộ lọc đầu ra kịp thấy). Ký tự giấu mặt khác để
// visibleWriter đổi ở đầu ra, như mọi trang.
func printable(s string) string {
	if utf8.ValidString(s) && !strings.ContainsRune(s, 0) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0:
			b.WriteString("⟨U+0000⟩")
		case r == utf8.RuneError && n == 1:
			b.WriteString(`⟨\x`)
			if s[i] < 0x10 {
				b.WriteByte('0')
			}
			b.WriteString(strings.ToUpper(strconv.FormatUint(uint64(s[i]), 16)))
			b.WriteString("⟩")
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// eventLink trả địa chỉ trang của một sự kiện từ ô mã và ô giờ của bảng kết quả, hay rỗng khi một trong hai không đúng
// dạng (câu có thể đặt tên cột "time" cho thứ khác).
func eventLink(id, at string) string {
	if !eventIDRe.MatchString(id) {
		return ""
	}
	if _, err := time.Parse(time.RFC3339Nano, at); err != nil {
		return ""
	}
	return "/events/" + id + "?time=" + url.QueryEscape(at)
}
