package web

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/search"
)

// Trang luật (LLD 09 mục 3.10): /rules, /rules/{id}, /new-rule và bảng thử trước khi bật. Mọi việc làm được bằng form
// và liên kết thường, không cần script. Quyền, kiểm toán và lời từ chối là của api.RuleDesk, chung với REST; trang chỉ
// đọc form và viết câu trả lời bằng tiếng Việt.

const (
	// maxRuleForm là trần thân form sửa. Rộng hơn nhiều so với tệp luật lớn nhất (mã hoá kiểu form dài gấp ba), để một
	// tệp dán quá cỡ vẫn được trả lại nguyên kèm lời giải thích thay vì mất chữ vì "form quá lớn".
	maxRuleForm = 1 << 20
	// enableDays là số ngày của lần thử đi trước nút bật cảnh báo (LLD 09 mục 3.7).
	enableDays = 7
)

// newRuleSample là tệp mẫu của ô viết luật mới. Nó phải lưu được nguyên như vậy (TestWeb_NewRule), để người viết chỉ
// cần sửa chỗ họ muốn khác.
const newRuleSample = `id: ten-luat-moi
version: 1
name: Tên hiện trên cảnh báo
severity: medium
mode: draft
every: 1m
window: 5m
step: 1m
entity: [src_endpoint.ip]
query: |
  class_uid=3002 status_id=2
  | stats count() as lan by src_endpoint.ip
  | where lan >= 10
`

// Tên tiếng Việt của những giá trị mà api trả bằng chữ của mã.
var (
	modeNames   = map[string]string{"draft": "nháp", "record": "chỉ ghi nhận", "alert": "cảnh báo", "paused": "tạm dừng"}
	healthNames = map[string]string{
		"ok": "ổn", "draft": "nháp, không chạy", "paused": "đang tạm dừng", "disabled": "đã bị ngắt vì lỗi",
		"broken": "đang hỏng", "never_ran": "chưa chạy lần nào", "partial": "chạy thiếu: có phần bị bỏ trong 24 giờ",
		"silent_30d": "30 ngày không khớp gì",
	}
	// unhealthy là những trạng thái người trực cần xem.
	unhealthy  = []string{"disabled", "broken", "partial", "silent_30d"}
	errorNames = map[string]string{
		"limit-rows": "đọc quá nhiều dòng", "limit-memory": "cần quá nhiều bộ nhớ", "timeout": "chạy quá thời gian",
		"store-unavailable": "kho sự kiện không trả lời", "kafka-unavailable": "Kafka không trả lời",
		"kafka-full": "Kafka hết chỗ", "clock-skew": "đồng hồ lệch", "query-error": "câu truy vấn lỗi",
		"panic": "siem-go gặp lỗi (panic)", "crash": "tiến trình jobs chết giữa lần chạy",
		"matcher_panic": "matcher gặp lỗi (panic) khi khớp luật này", "matcher_cpu": "luật tốn quá nhiều CPU nên matcher ngắt tạm",
		"error": "lỗi khác, xem log của jobs",
	}
	gapNames   = map[string]string{"paused": "tạm dừng", "broken": "đang hỏng", "late": "bỏ vì trễ", "cut": "bị cắt vì chạm trần"}
	gapReasons = map[string]string{
		"catch_up_limit": "quá hạn chạy bù", "too_old": "dữ liệu quá cũ",
		"matcher_panic": "matcher gặp lỗi với luật này", "matcher_cpu": "luật tốn quá nhiều CPU", "rate_limit": "quá nhiều tín hiệu trong một phút",
		"events_lost": "Kafka xoá sự kiện trước khi xét", "alert_lost": "Kafka xoá tín hiệu trước khi thành cảnh báo",
	}
	// warningNames đổi hai lời nhắc của api; lời khác thì in như nó đến.
	warningNames = map[string]string{
		api.WarnAbsence: absenceText,
		api.WarnNewRule: "Luật mới ghi nhận chưa đủ 7 ngày: so số này với những gì nó đã ghi nhận thật trước khi bật cảnh báo.",
	}
	backtestNames = map[string]string{
		"day": "Ngày", "signals": "Tín hiệu", "entities": "Thực thể", "suppressed": "Bị ngoại lệ chặn", "alerts": "Cảnh báo",
	}
)

// absenceText là lời nhắc của luật "ít hơn N".
const absenceText = `Luật "ít hơn N" chờ cửa sổ đóng rồi mới xét, và chỉ đếm được thứ đã gửi ít nhất một sự kiện khớp trong ` +
	`cửa sổ đó: máy hay người không gửi gì thì không ai thấy.`

// yamlLine tìm số dòng trong lỗi cú pháp của bộ đọc YAML, loại lỗi không gắn với khoá nào.
var yamlLine = regexp.MustCompile(`\bline ([0-9]+)\b`)

// ruleListData là dữ liệu của trang danh sách luật.
type ruleListData struct {
	Rows     []ruleRow
	CanWrite bool
}

// ruleRow là một dòng của danh sách luật.
type ruleRow struct {
	ID, Name, Mode, Severity, Health, LastMatch, Author string
	Bad                                                 bool
}

// ruleData là dữ liệu của trang một luật.
type ruleData struct {
	ID, Name, Mode, Severity, Entity, Schedule, Updated string
	Version                                             int32
	Broken, Promise                                     string
	Origin                                              string // luật đi kèm hay do Git quản: vì sao không sửa tại chỗ
	Absence                                             string // lời nhắc của luật "ít hơn N"; rỗng ở luật khác
	Done, Notice                                        string // việc vừa làm xong, và việc vừa không làm được
	Problems                                            []problemRow
	CompareTitle                                        string // khác rỗng khi lưu thua người khác
	Compare                                             []diffLine
	Editor                                              *editorData // nil: người xem không được sửa hay thử
	Source                                              string      // chỉ đọc, khi không có ô sửa
	Hidden                                              bool        // tệp đang lưu có ký tự giấu mặt
	Buttons                                             []modeButton
	EnableDays                                          int // số ngày của lần thử đi trước nút bật
	Health                                              []factRow
	Gaps                                                []gapRow
	Versions                                            []versionRow
	DiffTitle                                           string
	Diff                                                []diffLine
	// Upstream khác nil khi câu của luật lúc thêm từ kho khác câu cùng mã trong kho đang đi kèm.
	Upstream *api.UpstreamChange
}

// editorData là ô sửa YAML cùng hai nút của nó.
type editorData struct {
	Action, TestAction string
	Source             string // tệp điền sẵn, hay slot của chữ vừa gõ
	CanSave, CanTest   bool
	Copy               bool // nút lưu tạo bản sao (luật đi kèm) thay vì phiên bản mới
}

// problemRow là một chỗ sai của tệp vừa gửi, kèm đúng dòng đó.
type problemRow struct {
	Line               int
	Key, Message, Text string
}

// modeButton là một nút đổi chế độ. Enable là nút bật cảnh báo, đi qua bảng thử trước.
type modeButton struct {
	Label, To string
	Enable    bool
}

// factRow là một cặp tên và giá trị.
type factRow struct{ Name, Value string }

// gapRow là một quãng luật đã không xét.
type gapRow struct{ Why, From, To string }

// versionRow là một phiên bản trong danh sách.
type versionRow struct {
	Version    int32
	Author, At string
	Href       string
	Current    bool // đang được so ở trang này
}

// newRuleData là dữ liệu của trang chỉ có ô sửa: viết luật mới, hay giữ chữ đã gõ khi trang của luật không dựng được.
type newRuleData struct {
	Notice   string
	Problems []problemRow
	Editor   editorData
}

// ruleAttempt là một việc vừa gửi mà không làm được: những gì trang cần để nói lại với người bấm.
type ruleAttempt struct {
	source  string // chữ đã gõ; rỗng khi không có gì phải giữ
	notice  string
	err     error // để lấy chỗ sai của tệp
	compare bool  // lưu thua người khác: so bản đang lưu với chữ đã gõ
}

// lf đổi xuống dòng của trình duyệt (CRLF) về LF, để tệp được lưu, và chỗ sai được đếm, đúng như người viết thấy.
func lf(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

// spanText viết một khoảng thời gian bằng tiếng Việt, ví dụ "1 giờ 30 phút".
func spanText(d time.Duration) string {
	var parts []string
	for _, u := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "ngày"}, {time.Hour, "giờ"}, {time.Minute, "phút"}, {time.Second, "giây"}} {
		if n := d / u.size; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, u.name))
			d -= n * u.size
		}
	}
	if len(parts) == 0 {
		return "0 giây"
	}
	return strings.Join(parts, " ")
}

// named trả tên tiếng Việt của value trong names, hay chính value khi bảng không có nó: bản api mới hơn trang thì người
// xem vẫn thấy một chữ tra được.
func named(names map[string]string, value string) string {
	if name := names[value]; name != "" {
		return name
	}
	return value
}

// refusal trả lời từ chối của api trong err, hay nil khi err là thứ khác.
func refusal(err error) *api.Refused {
	refused, _ := errors.AsType[*api.Refused](err)
	return refused
}

// noRule là trang 404 của luật.
func (s *Site) noRule(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusNotFound, s.pages.message, view{Title: "Không có", Who: who, Data: "Không có luật hay lần thử này."})
}

// ruleFailed trả trang cho một việc không làm được mà không có chữ nào phải giữ: không có, không được phép, sai, hay
// kho chưa trả lời.
func (s *Site) ruleFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	switch refused := refusal(err); {
	case refused != nil && refused.Status() == http.StatusNotFound:
		s.noRule(w, r, who)
	case refused != nil && refused.Status() == http.StatusForbidden:
		s.render(w, r, http.StatusForbidden, s.pages.message,
			view{Title: "Không được phép", Who: who, Data: "Vai trò của bạn không được làm việc này."})
	case refused != nil && refused.Status() < http.StatusInternalServerError:
		s.render(w, r, refused.Status(), s.pages.message,
			view{Title: "Không làm được", Who: who, Data: "Không làm được: " + refused.Detail()})
	default:
		s.failed(w, r, err)
	}
}

// ruleList là GET /rules.
func (s *Site) ruleList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	rules, err := s.rules.List(r.Context())
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := ruleListData{CanWrite: who.Allows(auth.RulesDraft)}
	for _, x := range rules {
		row := ruleRow{
			ID: x.RuleID, Name: x.Name, Mode: named(modeNames, x.Mode), Severity: severityLabel(x.Level),
			LastMatch: "chưa lần nào", Author: x.UpdatedBy,
		}
		if x.Broken != "" {
			row.Severity = ""
		}
		if h := x.Health; h != nil {
			state := string(h.State)
			row.Health, row.Bad = named(healthNames, state), slices.Contains(unhealthy, state)
			if !h.LastMatch.IsZero() {
				row.LastMatch = localtime.Format(h.LastMatch, zone)
			}
		}
		data.Rows = append(data.Rows, row)
	}
	s.render(w, r, http.StatusOK, s.pages.rules, view{Title: "Luật", Who: who, Data: data})
}

// rulePage là GET /rules/{id}. ?diff=N chọn phiên bản được so với bản trước nó.
func (s *Site) rulePage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showRule(w, r, who, r.PathValue("id"), http.StatusOK, ruleAttempt{})
}

// showRule đọc luật id rồi trả trang của nó với mã status. at là việc vừa gửi mà không làm được; chữ đã gõ đi qua typed
// nên còn nguyên từng byte. Đọc không được mà đang giữ chữ thì trả trang chỉ có ô sửa, để chữ không mất.
func (s *Site) showRule(w http.ResponseWriter, r *http.Request, who auth.Principal, id string, status int, at ruleAttempt) {
	rule, err := s.rules.Get(r.Context(), id)
	echo := newTyped(at.source)
	if err != nil {
		if at.source == "" || refusal(err) == nil || refusal(err).Status() == http.StatusNotFound {
			s.ruleFailed(w, r, who, err)
			return
		}
		data := newRuleData{Notice: at.notice, Editor: editorData{Action: "/rules/" + id, Source: echo.slot, CanSave: true}}
		s.render(w, r, status, s.pages.newRule, view{Title: "Sửa luật", Who: who, Data: data}, echo)
		return
	}
	data := describeRule(rule, who)
	data.Notice = at.notice
	switch query := r.URL.Query(); {
	case r.Method != http.MethodGet:
	case query.Has("saved"):
		data.Done = fmt.Sprintf("Đã lưu bản %d.", rule.Version)
	case query.Has("switched"):
		data.Done = fmt.Sprintf("Đã đổi chế độ: luật đang ở bản %d, %s.", rule.Version, named(modeNames, rule.Mode))
	case query.Has("added"):
		data.Done = "Đã thêm từ kho. Luật đang là nháp nên chưa chạy."
	case query.Has("copied"):
		data.Done = "Đã lưu bản sao. Luật gốc vẫn chạy: tạm dừng nó nếu không muốn hai cảnh báo cho cùng một việc."
	}
	if at.source != "" {
		data.Problems = problemsOf(at.source, at.err)
		if data.Editor != nil {
			data.Editor.Source = echo.slot
		}
		if at.compare {
			data.CompareTitle = fmt.Sprintf("Bản %d đang lưu (−) khác chữ của bạn (+)", rule.Version)
			data.Compare = diffLines(splitLines(rule.Source), splitLines(at.source))
		}
	}
	zone := localtime.Zone(who.TimeZone)
	data.Updated = localtime.Format(rule.UpdatedAt, zone) + " bởi " + rule.UpdatedBy
	data.fillHealth(rule.Health, zone)
	data.fillVersions(rule, r.URL.Query().Get("diff"), zone)
	s.render(w, r, status, s.pages.rule, view{Title: "Luật: " + rule.Name, Who: who, Data: data}, echo)
}

// describeRule đổi một luật thành phần chữ của trang, cùng ô sửa và các nút mà who được dùng.
func describeRule(rule api.RuleDetail, who auth.Principal) ruleData {
	data := ruleData{
		ID: rule.RuleID, Name: rule.Name, Version: rule.Version, Mode: named(modeNames, rule.Mode),
		Severity: severityLabel(rule.Level), Entity: strings.Join(rule.Entity, ", "), Broken: rule.Broken,
		Hidden: strings.ContainsFunc(lf(rule.Source), hidden), Upstream: rule.Upstream,
	}
	switch {
	case rule.Broken != "":
		data.Severity = ""
	case rule.Realtime:
		data.Schedule = "Tức thời: thử trên từng sự kiện lúc nó tới, gộp cảnh báo theo khoảng " + spanText(rule.Span)
	case rule.Instant:
		data.Schedule = "Khớp từng sự kiện; chạy mỗi " + spanText(rule.Period)
	default:
		data.Schedule = "Đếm trong cửa sổ " + spanText(rule.Span) + ", trượt mỗi " + spanText(rule.Step) + "; chạy mỗi " +
			spanText(rule.Period)
	}
	switch {
	case rule.Absence:
		data.Absence = absenceText
		data.Schedule += "; chờ thêm " + spanText(rule.Wait) + " sau khi cửa sổ đóng"
	case rule.Guarantee > 0:
		data.Promise = "Luật chắc chắn bắt đợt đạt ngưỡng kéo dài tới " + spanText(rule.Guarantee) +
			" (cửa sổ trừ bước trượt). Đợt dài hơn có thể bị chia ra hai cửa sổ."
	case !rule.Instant && rule.Broken == "":
		data.Promise = "Các cửa sổ không gối nhau: đợt vắt qua ranh giới hai cửa sổ có thể lọt."
	}
	canSave, canTest := api.CanEdit(rule.Mode, who), who.Allows(auth.RulesDraft) && who.Allows(auth.EventsSearch)
	editor := editorData{
		Action: "/rules/" + rule.RuleID, TestAction: "/rules/" + rule.RuleID + "/test", Source: lf(rule.NextSource),
		CanTest: canTest,
	}
	switch {
	case rule.Managed:
		data.Origin, canSave = managedText(rule.RuleID), false
	case rule.Shipped:
		// Bản sao là một luật mới ở chế độ ghi nhận hay nháp, nên chỉ cần quyền viết nháp dù luật gốc đang canh.
		data.Origin, canSave = shippedText, who.Allows(auth.RulesDraft)
		editor.Action, editor.Copy, editor.Source = editor.Action+"/copy", true, lf(rule.Source)
	}
	editor.CanSave = canSave
	if canSave || canTest {
		data.Editor = &editor
	} else {
		data.Source = lf(rule.Source)
	}
	if who.Allows(auth.RulesPublish) && !rule.Managed {
		data.Buttons, data.EnableDays = modeButtons(rule.Mode, rule.Next, who.Allows(auth.EventsSearch)), enableDays
	}
	return data
}

// shippedText là lời của trang luật đi kèm.
const shippedText = "Luật đi kèm siem-go, nên không sửa tại chỗ: sửa chữ trong ô rồi lưu thành bản sao. Luật này vẫn bật, tắt " +
	"được, và vẫn chạy cho tới khi bạn tạm dừng nó."

// managedText là lời của trang một luật do Git quản.
func managedText(id string) string {
	return "Luật này được giữ trong Git, nên ở đây chỉ xem được: sửa tệp của nó rồi chạy siemctl rule sync. Cần dừng ngay thì " +
		"chạy siemctl rule release " + id + " trên máy chủ, rồi tạm dừng ở trang này."
}

// modeButtons đổi các chế độ luật sang được thành nút. Bật cảnh báo đòi xem bảng thử trước, nên người không được tìm sự
// kiện không có nút đó.
func modeButtons(mode string, next []string, canSearch bool) []modeButton {
	var out []modeButton
	for _, to := range next {
		b := modeButton{To: to}
		switch {
		case to == "draft":
			b.Label = "Về nháp"
		case to == "paused":
			b.Label = "Tạm dừng"
		case to == "alert":
			if !canSearch {
				continue
			}
			b.Label, b.Enable = "Xem số trước khi bật cảnh báo", true
		case mode == "alert":
			b.Label = "Về chỉ ghi nhận"
		case mode == "paused":
			b.Label = "Chạy lại (chỉ ghi nhận)"
		default:
			b.Label = "Bắt đầu ghi nhận"
		}
		out = append(out, b)
	}
	return out
}

// fillHealth đưa sức khoẻ h vào trang, giờ theo múi zone.
func (d *ruleData) fillHealth(h *api.HealthInfo, zone *time.Location) {
	if h == nil {
		return
	}
	at := func(name string, t time.Time) {
		if !t.IsZero() {
			d.Health = append(d.Health, factRow{name, localtime.Format(t, zone)})
		}
	}
	d.Health = append(d.Health, factRow{"Trạng thái", named(healthNames, string(h.State))})
	if h.Error != "" {
		text := named(errorNames, h.Error)
		if !h.ErrorSince.IsZero() {
			text += ", từ " + localtime.Format(h.ErrorSince, zone)
		}
		d.Health = append(d.Health, factRow{"Lỗi", text})
	}
	at("Bị ngắt lúc", h.DisabledAt)
	at("Chạy lần cuối", h.LastRun)
	at("Chạy trọn lần cuối", h.LastOK)
	at("Chạy thiếu lần cuối", h.PartialAt)
	at("Khớp lần cuối", h.LastMatch)
	if e := h.EmptyEntity; e != nil {
		d.Health = append(d.Health, factRow{"Thực thể rỗng", fmt.Sprintf("%.0f%% trong %d tín hiệu", math.Round(100*e.Ratio), e.Sample)})
	}
	for _, g := range h.Gaps {
		why := named(gapNames, g.Kind)
		if g.Reason != "" {
			why += ": " + named(gapReasons, g.Reason)
		}
		d.Gaps = append(d.Gaps, gapRow{why, localtime.Format(g.From, zone), localtime.Format(g.To, zone)})
	}
}

// fillVersions đưa danh sách phiên bản và phần so một phiên bản với bản trước nó vào trang. pick là tham số diff của địa
// chỉ; không đọc được hay không có bản đó thì so bản đang chạy.
func (d *ruleData) fillVersions(rule api.RuleDetail, pick string, zone *time.Location) {
	source := make(map[int32]string, len(rule.Versions))
	for _, v := range rule.Versions {
		source[v.Version] = v.Source
	}
	selected := rule.Version
	if n, ok := parseVersion(pick); ok {
		if _, exists := source[n]; exists {
			selected = n
		}
	}
	for _, v := range rule.Versions {
		d.Versions = append(d.Versions, versionRow{
			Version: v.Version, Author: v.Author, At: localtime.Format(v.CreatedAt, zone), Current: v.Version == selected,
			Href: "/rules/" + rule.RuleID + "?diff=" + strconv.Itoa(int(v.Version)),
		})
	}
	before, ok := source[selected-1]
	if !ok {
		d.DiffTitle = fmt.Sprintf("Bản %d là bản đầu, không có bản trước để so.", selected)
		return
	}
	d.DiffTitle = fmt.Sprintf("Bản %d (+) khác bản %d (−)", selected, selected-1)
	d.Diff = diffLines(splitLines(before), splitLines(source[selected]))
}

// parseVersion đọc một số phiên bản: số nguyên dương.
func parseVersion(s string) (int32, bool) {
	n, err := strconv.ParseInt(s, 10, 32)
	return int32(n), err == nil && n > 0
}

// problemsOf đổi lời từ chối trong err thành các chỗ sai, kèm đúng dòng của source. Lỗi cú pháp YAML không gắn với khoá
// nào, nên số dòng lấy từ chính câu lỗi.
func problemsOf(source string, err error) []problemRow {
	refused := refusal(err)
	if refused == nil || refused.Status() != http.StatusBadRequest {
		return nil
	}
	lines := splitLines(source)
	text := func(n int) string {
		if n < 1 || n > len(lines) {
			return ""
		}
		return lines[n-1]
	}
	var out []problemRow
	for _, f := range refused.Fields() {
		out = append(out, problemRow{Line: f.Line, Key: f.Key, Message: f.Message, Text: text(f.Line)})
	}
	if len(out) == 0 {
		p := problemRow{Message: refused.Detail()}
		if m := yamlLine.FindStringSubmatch(p.Message); m != nil {
			p.Line, _ = strconv.Atoi(m[1])
			p.Text = text(p.Line)
		}
		out = append(out, p)
	}
	return out
}

// ruleNew là GET /new-rule.
func (s *Site) ruleNew(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	data := newRuleData{Editor: editorData{Action: "/rules", Source: newRuleSample, CanSave: true}}
	s.render(w, r, http.StatusOK, s.pages.newRule, view{Title: "Viết luật mới", Who: who, Data: data})
}

// ruleCreate là POST /rules.
func (s *Site) ruleCreate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxRuleForm, "Không lưu được") {
		return
	}
	source := lf(r.PostForm.Get("source"))
	change, err := s.rules.Create(r.Context(), actor(w, r, who), []byte(source))
	if err == nil {
		http.Redirect(w, r, "/rules/"+change.RuleID+"?saved=1", http.StatusSeeOther) //nolint:gosec // G710: mã luật đã qua phép kiểm của tệp luật
		return
	}
	refused := refusal(err)
	if refused == nil || refused.Status() == http.StatusForbidden {
		s.ruleFailed(w, r, who, err)
		return
	}
	echo := newTyped(source)
	data := newRuleData{
		Notice: "Chưa lưu: tệp có chỗ sai.", Problems: problemsOf(source, err),
		Editor: editorData{Action: "/rules", Source: echo.slot, CanSave: true},
	}
	switch {
	case refused.Detail() == api.DetailUnprovenSigma:
		data.Notice = "Chưa lưu: " + unprovenText
	case refused.Status() == http.StatusConflict:
		data.Notice = "Chưa lưu: đã có luật mang mã này, hay đã đủ số luật cho phép."
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		data.Notice = unavailable(err)
	}
	s.render(w, r, refused.Status(), s.pages.newRule, view{Title: "Viết luật mới", Who: who, Data: data}, echo)
}

// ruleCopy là POST /rules/{id}/copy: lưu chữ trong ô, sửa từ một luật đi kèm, thành luật mới rồi chuyển tới trang của nó.
// Không được thì trả trang của luật gốc, giữ chữ đã gõ.
func (s *Site) ruleCopy(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxRuleForm, "Không lưu được") {
		return
	}
	id, source := r.PathValue("id"), lf(r.PostForm.Get("source"))
	change, err := s.rules.Copy(r.Context(), actor(w, r, who), id, []byte(source))
	if err == nil {
		http.Redirect(w, r, "/rules/"+change.RuleID+"?copied=1", http.StatusSeeOther) //nolint:gosec // G710: mã luật đã qua phép kiểm của tệp luật
		return
	}
	refused := refusal(err)
	if refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound {
		s.ruleFailed(w, r, who, err)
		return
	}
	at := ruleAttempt{source: source, notice: "Chưa lưu bản sao: tệp có chỗ sai.", err: err}
	switch {
	case refused.Detail() == api.DetailUnprovenSigma:
		at.notice = "Chưa lưu bản sao: " + unprovenText
	case refused.Status() == http.StatusConflict:
		at.notice = "Chưa lưu bản sao: mã đó đã có luật dùng, hay đã đủ số luật cho phép. Đổi dòng id trong ô rồi lưu lại."
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		at.notice = unavailable(err)
	}
	s.showRule(w, r, who, id, refused.Status(), at)
}

// ruleSave là POST /rules/{id}: lưu chữ trong ô làm phiên bản kế.
func (s *Site) ruleSave(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxRuleForm, "Không lưu được") {
		return
	}
	id, source := r.PathValue("id"), lf(r.PostForm.Get("source"))
	change, err := s.rules.Update(r.Context(), actor(w, r, who), id, []byte(source))
	if err == nil {
		http.Redirect(w, r, "/rules/"+change.RuleID+"?saved=1", http.StatusSeeOther) //nolint:gosec // G710: mã luật đã qua detect.ValidID
		return
	}
	refused := refusal(err)
	if refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound {
		s.ruleFailed(w, r, who, err)
		return
	}
	at := ruleAttempt{source: source, notice: "Chưa lưu: tệp có chỗ sai.", err: err}
	switch {
	case refused.Status() == http.StatusConflict:
		at.notice, at.compare = s.conflictNotice(r.Context(), who, id), true
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		at.notice = unavailable(err)
	}
	s.showRule(w, r, who, id, refused.Status(), at)
}

// conflictNotice nói ai đã sửa luật id trong lúc người này đang sửa, và phải làm gì. Không đọc được thì chỉ nói phần
// chắc chắn.
func (s *Site) conflictNotice(ctx context.Context, who auth.Principal, id string) string {
	rule, err := s.rules.Get(ctx, id)
	switch {
	case err != nil:
		return "Chưa lưu: luật đã sang bản khác. Tải lại trang để xem bản mới."
	case rule.Managed:
		return "Chưa lưu: luật vừa được giữ trong Git. Chép chữ của bạn vào tệp của nó."
	case rule.Shipped:
		return "Chưa lưu: luật đi kèm không sửa tại chỗ. Lưu chữ của bạn thành bản sao."
	}
	return fmt.Sprintf("Chưa lưu. Luật đang ở bản %d (%s lưu lúc %s). Phần dưới so bản đó với chữ của bạn; gộp lại rồi đặt version: %d.",
		rule.Version, rule.UpdatedBy, localtime.Format(rule.UpdatedAt, localtime.Zone(who.TimeZone)), rule.Version+1)
}

// ruleMode là POST /rules/{id}/mode. Form mang phiên bản người bấm đang nhìn.
func (s *Site) ruleMode(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không đổi được chế độ") {
		return
	}
	version, ok := parseVersion(r.PostForm.Get("version"))
	if !ok {
		s.message(w, r, http.StatusBadRequest, "Không đổi được chế độ", "Form thiếu số phiên bản.")
		return
	}
	id := r.PathValue("id")
	change, err := s.rules.SetMode(r.Context(), actor(w, r, who), id, r.PostForm.Get("to"), version)
	if err == nil {
		http.Redirect(w, r, "/rules/"+change.RuleID+"?switched=1", http.StatusSeeOther) //nolint:gosec // G710: mã luật đã qua detect.ValidID
		return
	}
	if refused := refusal(err); refused != nil && refused.Status() == http.StatusConflict {
		notice := "Chưa đổi chế độ: luật đã sang bản khác, chế độ không đổi được như vậy, hay luật đang được giữ trong Git. " +
			"Xem lại rồi bấm lại."
		if refused.Detail() == api.DetailUnprovenSigma {
			notice = "Chưa đổi chế độ: " + unprovenText
		}
		s.showRule(w, r, who, id, http.StatusConflict, ruleAttempt{notice: notice})
		return
	}
	s.ruleFailed(w, r, who, err)
}

// ruleTest là POST /rules/{id}/test: đặt một lần thử rồi chuyển tới bảng số của nó. then=enable là nút bật cảnh báo: thử
// bản đang lưu, và trang kết quả có nút bật cho đúng phiên bản đó. Không thì thử chữ trong ô mà không lưu.
func (s *Site) ruleTest(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxRuleForm, "Không thử được") {
		return
	}
	id := r.PathValue("id")
	enable := r.PostForm.Get("then") == "enable"
	version, versionOK := parseVersion(r.PostForm.Get("version"))
	var source string
	if !enable {
		source = lf(r.PostForm.Get("source"))
	} else if !versionOK {
		s.message(w, r, http.StatusBadRequest, "Không thử được", "Form thiếu số phiên bản.")
		return
	}
	days, err := strconv.Atoi(r.PostForm.Get("days"))
	if err != nil {
		days = 0 // ngoài khoảng cho phép: gói search từ chối, cùng câu với một số quá lớn
	}
	job, err := s.rules.Test(r.Context(), actor(w, r, who), id, days, source)
	if err == nil {
		to := "/rules/" + id + "/test/" + job.ID.String()
		if enable {
			to += "?enable=" + strconv.Itoa(int(version))
		}
		http.Redirect(w, r, to, http.StatusSeeOther) //nolint:gosec // G710: id đã qua detect.ValidID trong Test
		return
	}
	refused := refusal(err)
	if refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound {
		s.ruleFailed(w, r, who, err)
		return
	}
	at := ruleAttempt{source: source, notice: "Chưa thử được: " + refused.Detail(), err: err}
	switch {
	case refused.Status() == http.StatusBadRequest && len(refused.Fields()) > 0:
		at.notice = "Chưa thử được: tệp có chỗ sai."
	case refused.Status() == http.StatusTooManyRequests:
		w.Header().Set("Retry-After", retryAfter)
		at.notice = "Có quá nhiều câu đang chờ chạy. Thử lại sau vài giây."
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		at.notice = unavailable(err)
	}
	s.showRule(w, r, who, id, refused.Status(), at)
}

// ruleTestData là dữ liệu của trang bảng thử.
type ruleTestData struct {
	ID, Name, State, Window string
	Warnings                []string
	Pending                 bool
	Events                  string
	Read, Total             int64
	Gone, Detail            string
	Done                    bool
	Summary                 string
	Columns                 []string
	Rows                    [][]string
	Partial                 []flagRow
	EnableNote              string // vì sao không có nút bật dù người này muốn bật
	Enable                  bool
	Version                 int32
}

// ruleTestPage là GET /rules/{id}/test/{search}. Câu phải là lần thử của chính luật này và của chính người xem.
// ?enable=N nghĩa là người này đến từ nút bật cảnh báo khi luật ở bản N.
func (s *Site) ruleTestPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id := r.PathValue("id")
	searchID, ok := parseID(r.PathValue("search"))
	if !ok {
		s.noRule(w, r, who)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	job, err := s.searches.Get(ctx, who, searchID)
	if errors.Is(err, search.ErrNotFound) || (err == nil && (job.Kind != search.KindBacktest || job.Rule != id)) {
		s.noRule(w, r, who)
		return
	}
	if err != nil {
		s.failed(w, r, err)
		return
	}
	rule, err := s.rules.Get(ctx, id)
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	zone := localtime.Zone(who.TimeZone)
	data := ruleTestData{
		ID: id, Name: rule.Name, Version: rule.Version, State: stateNames[job.State],
		Window: localtime.Format(job.Earliest, zone) + " – " + localtime.Format(job.Latest, zone),
	}
	for _, warning := range job.Warnings {
		data.Warnings = append(data.Warnings, named(warningNames, warning))
	}
	switch job.State {
	case search.Queued, search.Running:
		data.Pending, data.Read, data.Total = true, job.RowsRead, job.RowsTotal
		data.Events = "/v1/searches/" + job.ID.String() + "/events"
	case search.Failed:
		data.Gone = named(failures, job.ErrorCode) + " (mã " + job.ErrorCode + ")"
		data.Detail = job.ErrorText
	case search.Canceled:
		data.Gone = "Lần thử này đã huỷ."
	case search.Expired:
		data.Gone = expiredText
	case search.Done:
		page, err := s.searches.Page(ctx, who, searchID, 0)
		switch {
		case errors.Is(err, search.ErrExpired):
			data.Gone = expiredText
		case errors.Is(err, search.ErrResultLost):
			data.Gone = lostText
		case err != nil:
			s.failed(w, r, err)
			return
		default:
			data.fill(page)
		}
	}
	// Chỉ khi bảng số đã hiện: lần thử hỏng, bị huỷ, hết hạn hay mất kết quả thì người bấm chưa thấy gì để quyết.
	if query := r.URL.Query(); query.Has("enable") && data.Done && who.Allows(auth.RulesPublish) {
		switch seen, ok := parseVersion(query.Get("enable")); {
		case !ok || seen != rule.Version:
			data.EnableNote = "Luật đã đổi sau lần thử này, nên số ở đây không phải của bản đang chạy. Về trang của luật và thử lại."
		case rule.Managed:
			data.EnableNote = managedText(rule.RuleID)
		case !slices.Contains(rule.Next, "alert"):
			data.EnableNote = "Luật đang ở chế độ " + named(modeNames, rule.Mode) + ", không bật cảnh báo từ đây được."
		default:
			data.Enable = true
		}
	}
	s.render(w, r, http.StatusOK, s.pages.ruleTest, view{Title: "Thử luật: " + rule.Name, Who: who, Data: data})
}

// fill đưa bảng số của lần thử vào trang, cùng một câu tổng số cảnh báo nó sẽ tạo.
func (d *ruleTestData) fill(p search.Page) {
	d.Done, d.Rows = true, p.Rows
	for _, column := range p.Columns {
		d.Columns = append(d.Columns, named(backtestNames, column))
	}
	for _, flag := range p.Partial {
		d.Partial = append(d.Partial, flagRow{Name: flag, Why: flagTexts[flag]})
	}
	at, alerts := slices.Index(p.Columns, "alerts"), 0
	for _, row := range p.Rows {
		if at >= 0 && at < len(row) {
			n, _ := strconv.Atoi(row[at]) // gói detect viết số; ô lạ thì không cộng
			alerts += n
		}
	}
	d.Summary = fmt.Sprintf("Nếu đã bật: %d cảnh báo trong %d ngày.", alerts, len(p.Rows))
	if len(p.Partial) > 0 {
		d.Summary = fmt.Sprintf("Nếu đã bật: ít nhất %d cảnh báo trong %d ngày.", alerts, len(p.Rows))
	}
}
