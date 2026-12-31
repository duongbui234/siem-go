package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang danh sách cảnh báo (LLD 07 mục 3.7): /alerts là cả trang, /alerts/rows là riêng phần bảng cho việc tự hỏi lại.

const (
	// pageSize là số cảnh báo mỗi trang; countCap là trần đếm của mỗi thẻ, chạm thì hiện "999+" (LLD 07 mục 5).
	pageSize = 50
	countCap = 1000
)

// tabNames là ba thẻ theo thứ tự hiện.
var tabNames = []struct {
	status alert.Status
	name   string
}{{alert.StatusNew, "Mới"}, {alert.StatusAcknowledged, "Đã nhận"}, {alert.StatusClosed, "Đã đóng"}}

// severityNames là tên tiếng Việt của mức độ; trang in kèm con số của nó.
var severityNames = map[alert.Severity]string{
	alert.SeverityInfo: "thông tin", alert.SeverityLow: "thấp", alert.SeverityMedium: "vừa",
	alert.SeverityHigh: "cao", alert.SeverityCritical: "nghiêm trọng",
}

// cursorRe là dạng của tham số after: thời điểm tạo tính bằng micro giây, dấu chấm, mã cảnh báo. Không ký: nó chỉ là
// chỗ bắt đầu đọc, và câu đọc nào cũng lọc theo phạm vi của người đang xem, nên sửa tay không thấy thêm được gì.
var cursorRe = regexp.MustCompile(`^([0-9]{1,16})\.([0-9a-f]{64})$`)

// listQuery là địa chỉ của trang danh sách đã kiểm.
type listQuery struct {
	status alert.Status
	after  alert.Position // zero là trang đầu
}

// parseListQuery đọc tham số của /alerts, hay của /alerts/rows khi paged = false (phần tự hỏi lại chỉ có ở trang
// đầu). Tham số sai thì false: bỏ qua nó sẽ cho người xem một danh sách khác cái họ tưởng. Tham số lạ thì bỏ qua.
func parseListQuery(raw string, paged bool) (listQuery, bool) {
	values, err := url.ParseQuery(raw)
	if err != nil || len(values["status"]) > 1 || len(values["after"]) > 1 {
		return listQuery{}, false
	}
	q := listQuery{status: alert.StatusNew}
	if values.Has("status") {
		if q.status = alert.Status(values.Get("status")); !q.status.Valid() {
			return listQuery{}, false
		}
	}
	if values.Has("after") {
		m := cursorRe.FindStringSubmatch(values.Get("after"))
		if m == nil || !paged {
			return listQuery{}, false
		}
		micros, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil {
			return listQuery{}, false
		}
		q.after = alert.Position{CreatedAt: time.UnixMicro(micros).UTC(), AlertID: m[2]}
	}
	return q, true
}

// listData là dữ liệu của trang danh sách, cho cả khung lẫn mảnh bảng.
type listData struct {
	Tabs    []tabLink
	Now     string // lúc đọc kho, để người xem biết bảng cũ tới đâu
	Refresh string // địa chỉ tự hỏi lại; rỗng ở trang sau, nơi bảng không tự đổi
	Rows    []listRow
	Newest  string // đường về trang đầu; rỗng khi đang ở trang đầu
	Older   string // đường tới trang cũ hơn; rỗng khi hết
}

// tabLink là một thẻ trạng thái.
type tabLink struct {
	Name, Count, Href string
	Current           bool
}

// listRow là một dòng cảnh báo, mọi ô đã thành chữ. Chữ do người gửi log đặt được: html/template thoát nó.
type listRow struct {
	ID                                 string // cho đường tới trang của cảnh báo
	Severity, At, Rule, Count, Sources string
	Entity                             []entityRef
	Truncated                          bool // một giá trị thực thể đã bị cắt lúc lưu
	Late                               bool // phát hiện muộn: dò lùi tìm ra trên log đã lưu (ADR-0062)
}

// readList đọc số đếm và một trang cảnh báo trong phạm vi của who. Hỏi dư một dòng để biết còn trang sau mà không cần
// đếm.
func (s *Site) readList(ctx context.Context, who auth.Principal, q listQuery) (listData, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	counts, err := s.alerts.Counts(ctx, who.Scope, countCap)
	if err != nil {
		return listData{}, err
	}
	alerts, err := s.alerts.List(ctx, who.Scope, q.status, q.after, pageSize+1)
	if err != nil {
		return listData{}, err
	}

	path := "/alerts?status=" + string(q.status)
	zone := localtime.Zone(who.TimeZone)
	data := listData{Now: localtime.Format(time.Now(), zone)}
	for i, n := range []int{counts.New, counts.Acknowledged, counts.Closed} {
		t := tabLink{
			Name: tabNames[i].name, Count: strconv.Itoa(n), Href: "/alerts?status=" + string(tabNames[i].status),
			Current: tabNames[i].status == q.status,
		}
		if n >= countCap {
			t.Count = strconv.Itoa(countCap-1) + "+"
		}
		data.Tabs = append(data.Tabs, t)
	}
	if q.after == (alert.Position{}) {
		data.Refresh = "/alerts/rows?status=" + string(q.status)
	} else {
		data.Newest = path
	}
	if len(alerts) > pageSize {
		alerts = alerts[:pageSize]
		last := alerts[pageSize-1]
		data.Older = path + "&after=" + strconv.FormatInt(last.CreatedAt.UnixMicro(), 10) + "." + last.ID
	}
	for _, a := range alerts {
		data.Rows = append(data.Rows, toRow(a, zone, who.Allows(auth.EventsSearch)))
	}
	return data, nil
}

// toRow đổi một cảnh báo thành chữ của một dòng bảng, giờ theo múi zone. profiles: người xem được mở hồ sơ.
func toRow(a alert.Alert, zone *time.Location, profiles bool) listRow {
	return listRow{
		ID: a.ID, Severity: severityLabel(a.Severity), At: localtime.Format(a.CreatedAt, zone), Rule: a.RuleName,
		Entity: entityRefs(a, profiles), Truncated: a.EntityTruncated,
		Count: strconv.FormatInt(a.EventCount, 10), Sources: strings.Join(a.SourceIDs, ", "), Late: a.RunKind == alert.RunBackmatch,
	}
}

// entityRef là một trường thực thể của cảnh báo trên trang: tên, giá trị, và đường tới hồ sơ khi có.
type entityRef struct{ Name, Value, Href string }

// entityRefs đổi thực thể của a thành dạng trang hiện được bấm. Giá trị có thể đã bị cắt lúc lưu thì không có liên kết:
// hồ sơ của phần đầu một chuỗi là hồ sơ của một thứ khác.
func entityRefs(a alert.Alert, profiles bool) []entityRef {
	out := make([]entityRef, len(a.Entity))
	for i, e := range a.Entity {
		out[i] = entityRef{Name: e.Name, Value: e.Value}
		if profiles && (!a.EntityTruncated || !alert.MayBeCut(e.Value)) {
			out[i].Href = profileLink(e.Name, e.Value)
		}
	}
	return out
}

// entities viết mỗi trường thực thể của a thành "tên = giá trị".
func entities(a alert.Alert) []string {
	out := make([]string, len(a.Entity))
	for i, e := range a.Entity {
		out[i] = e.Name + " = " + e.Value
	}
	return out
}

// severityLabel viết mức độ thành số kèm tên, ví dụ "4 cao".
func severityLabel(s alert.Severity) string {
	out := strconv.Itoa(int(s))
	if name := severityNames[s]; name != "" {
		out += " " + name
	}
	return out
}

// alertList là GET /alerts.
func (s *Site) alertList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.listPage(w, r, who, true, "layout", func(data listData) any {
		return view{Title: "Cảnh báo", Who: who, Data: data}
	})
}

// alertRows là GET /alerts/rows: chỉ mảnh bảng, cho static/app.js thay vào trang đang mở. Đường này Passive: nó không
// giữ phiên sống.
func (s *Site) alertRows(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.listPage(w, r, who, false, "rows", func(data listData) any { return data })
}

// listPage là phần chung của hai đường: kiểm địa chỉ, đọc kho, dựng mẫu name với dữ liệu mà wrap gói.
func (s *Site) listPage(w http.ResponseWriter, r *http.Request, who auth.Principal, paged bool, name string,
	wrap func(listData) any,
) {
	q, ok := parseListQuery(r.URL.RawQuery, paged)
	if !ok {
		s.render(w, r, http.StatusBadRequest, s.pages.message,
			view{Title: "Địa chỉ không đúng", Who: who, Data: "Không có danh sách nào ứng với địa chỉ này."})
		return
	}
	data, err := s.readList(r.Context(), who, q)
	if err != nil {
		s.failed(w, r, err)
		return
	}
	s.execute(w, r, http.StatusOK, s.pages.alerts, name, wrap(data))
}
