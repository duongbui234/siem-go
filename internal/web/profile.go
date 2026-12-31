package web

// Hồ sơ một máy, một người, một địa chỉ (LLD 13 mục 3.7): một trang ghép từ vài câu tìm về đúng giá trị đó, cùng những
// cảnh báo có nó làm thực thể. Phần số đi cùng đường với trang bảng số (api.Dashboards, trang khai ở content/profiles/),
// nên quyền, phạm vi nguồn, kiểm toán và việc coi giá trị là hằng chứ không là chữ của câu không phải làm lại.

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

const (
	// maxProfileValue bằng trần một giá trị biến của trang (LLD 11b mục 2.8): dài hơn thì không có liên kết, vì bấm vào
	// sẽ ra 400.
	maxProfileValue = 1 << 10
	// maxProfileAlerts là số cảnh báo mới nhất hiện trên hồ sơ.
	maxProfileAlerts = 20
)

// profileKind là một loại hồ sơ: chữ gọi nó và những trường thực thể mà cảnh báo của nó mang.
type profileKind struct {
	label  string
	fields []string
}

// profileKinds là ba loại, khoá là phần đường dẫn và cũng là mã trang trong content/profiles/. Địa chỉ xét cả đầu nguồn
// lẫn đầu đích.
var profileKinds = map[string]profileKind{
	"may":   {label: "máy", fields: []string{"device.hostname"}},
	"nguoi": {label: "người", fields: []string{"user.name"}},
	"ip":    {label: "địa chỉ", fields: []string{"src_endpoint.ip", "dst_endpoint.ip"}},
}

// profileLink trả đường tới hồ sơ của giá trị value ở trường field, hay rỗng khi trường đó không có hồ sơ hay giá trị
// không mở được thành hồ sơ. Giá trị có ký tự giấu mặt hay byte hỏng thì không có liên kết, cùng lý do với liên kết lọc:
// ô nhập đổi chúng thành dấu ⟨…⟩, nên trang mở ra là của một chuỗi khác. Nơi gọi tự xét người xem có quyền tìm sự kiện.
func profileLink(field, value string) string {
	if value == "" || len(value) > maxProfileValue || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, hidden) || strings.ContainsFunc(value, unicode.IsControl) {
		return ""
	}
	for name, kind := range profileKinds {
		if !slices.Contains(kind.fields, field) {
			continue
		}
		if _, err := netip.ParseAddr(value); name == "ip" && err != nil {
			return ""
		}
		return "/profiles/" + name + "?v=" + url.QueryEscape(value)
	}
	return ""
}

// profileData là dữ liệu của trang hồ sơ. Value mang slot của chữ vừa gõ (xem typed); Latest, Refresh và Geo như ở
// dashboardData.
type profileData struct {
	Kind, Label, Value string
	Ranges             []rangeOption
	Latest, Refresh    string
	Panels             panelsData
	Geo                bool
	CanAlerts          bool
	Alerts             []profileAlert
	MoreAlerts         bool // còn cảnh báo cũ hơn những cái đang hiện
}

// profileAlert là một dòng cảnh báo trên hồ sơ, mọi ô đã thành chữ.
type profileAlert struct {
	ID, Severity, At, Rule, Status, Count string
	Late                                  bool // phát hiện muộn (ADR-0062)
}

// profilePage là GET /profiles/{kind}?v=…: cảnh báo của thực thể rồi các ô số.
func (s *Site) profilePage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	res, kind, value, ok := s.viewProfile(w, r, who, false)
	if !ok {
		return
	}
	zone := localtime.Zone(who.TimeZone)
	echo := newTyped(value)
	data := profileData{
		Kind: res.Page.ID, Label: kind.label, Value: echo.slot, Ranges: rangeOptions(res.Earliest),
		Panels: panelsOf(res, zone), CanAlerts: who.Allows(auth.AlertsRead),
		Geo: slices.ContainsFunc(res.Panels, func(p api.DashboardPanel) bool { return p.Plan != nil && p.Plan.ReadsGeo() }),
	}
	if res.Latest != "now" {
		data.Latest = res.Latest
	}
	if data.Panels.Next > 0 {
		data.Refresh = "/profiles/" + res.Page.ID + "/panels?" + profileQuery(res)
	}
	if data.CanAlerts {
		var err error
		if data.Alerts, data.MoreAlerts, err = s.profileAlerts(r.Context(), who, kind, value, zone); err != nil {
			s.failed(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, s.pages.profile, view{Title: res.Page.Name + ": " + value, Who: who, Data: data}, echo)
}

// profilePanels là GET /profiles/{kind}/panels: riêng phần các ô cho lượt tự làm mới. Đường Passive như của bảng số.
func (s *Site) profilePanels(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	res, _, _, ok := s.viewProfile(w, r, who, true)
	if !ok {
		return
	}
	s.execute(w, r, http.StatusOK, s.pages.profile, "panels", panelsOf(res, localtime.Zone(who.TimeZone)))
}

// viewProfile đọc địa chỉ, hỏi số, và trả lời lỗi; value là giá trị của hồ sơ. ok = false là đã trả lời xong. Chỉ nhận
// v, earliest, latest, mỗi thứ một lần: tên khác là địa chỉ gõ sai, và bỏ qua nó thì trang trả số không như người gõ
// tưởng.
func (s *Site) viewProfile(w http.ResponseWriter, r *http.Request, who auth.Principal, auto bool) (
	res api.DashboardResult, kind profileKind, value string, ok bool,
) {
	// bad trả 400 với câu nói.
	bad := func(text string) {
		s.render(w, r, http.StatusBadRequest, s.pages.message, view{Title: "Địa chỉ sai", Who: who, Data: text})
	}
	name := r.PathValue("kind")
	kind, known := profileKinds[name]
	if !known {
		s.NotFound(w, r)
		return res, kind, "", false
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		bad("Địa chỉ không đọc được.")
		return res, kind, "", false
	}
	params := url.Values{}
	for key, v := range values {
		switch {
		case key == "v" && len(v) == 1:
			value = v[0]
			params.Set("var.v", v[0])
		case (key == "earliest" || key == "latest") && len(v) == 1:
			params.Set(key, v[0])
		default:
			bad("Chỉ nhận v, earliest và latest, mỗi thứ một lần.")
			return res, kind, "", false
		}
	}
	// Trang khai trường src_endpoint.ip cũng nhận một dải CIDR; hồ sơ thì của một địa chỉ.
	if _, err := netip.ParseAddr(value); name == "ip" && err != nil {
		bad("Hồ sơ địa chỉ cần đúng một địa chỉ IP.")
		return res, kind, "", false
	}
	req, err := api.ParseDashboardQuery(name, params)
	if err != nil {
		bad("Địa chỉ không đọc được.")
		return res, kind, "", false
	}
	req.Profile, req.Auto = true, auto
	res, ok = s.askDashboard(w, r, who, req)
	return res, kind, value, ok
}

// profileQuery viết lại giá trị và khoảng giờ thành tham số địa chỉ, cho lượt tự làm mới.
func profileQuery(res api.DashboardResult) string {
	return url.Values{"v": {res.Vars["v"]}, "earliest": {res.Earliest}, "latest": {res.Latest}}.Encode()
}

// profileAlerts đọc những cảnh báo mới nhất có thực thể là value, trong phạm vi nguồn của who. more là còn nữa. Không
// lọc theo khoảng giờ của trang: cảnh báo cũ của một máy là thứ người điều tra cần thấy dù đang xem một giờ.
func (s *Site) profileAlerts(ctx context.Context, who auth.Principal, kind profileKind, value string, zone *time.Location) (
	out []profileAlert, more bool, err error,
) {
	// Cảnh báo cất địa chỉ ở dạng chuẩn; người gõ có thể viết IPv6 dài.
	if addr, err := netip.ParseAddr(value); err == nil && slices.Contains(kind.fields, "src_endpoint.ip") {
		value = addr.Unmap().String()
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	alerts, err := s.alerts.ByEntityValue(ctx, who.Scope, kind.fields, value, maxProfileAlerts+1)
	if err != nil {
		return nil, false, err
	}
	if len(alerts) > maxProfileAlerts {
		alerts, more = alerts[:maxProfileAlerts], true
	}
	for _, a := range alerts {
		row := profileAlert{
			ID: a.ID, Severity: severityLabel(a.Severity), At: localtime.Format(a.CreatedAt, zone), Rule: a.RuleName,
			Count: strconv.FormatInt(a.EventCount, 10), Late: a.RunKind == alert.RunBackmatch,
		}
		for _, tab := range tabNames {
			if tab.status == a.Status {
				row.Status = tab.name
			}
		}
		out = append(out, row)
	}
	return out, more, nil
}
