package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/deploy/collectors"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang nguồn (LLD 09 mục 3.10): /sources liệt kê và tạo nguồn, /sources/{id} sửa nguồn, cấp và thu hồi token. Quyền,
// phạm vi nguồn, kiểm toán và lời từ chối là của api.SourceDesk, chung với REST. Phần địa chỉ syslog không mã hoá ở
// addresses.go.
//
// Token hiện đúng một lần, ngay trong phản hồi của POST cấp nó: không chuyển hướng, vì chuyển hướng thì token phải nằm
// trong địa chỉ, cookie hay bộ nhớ máy chủ. Tải lại trang đó là gửi lại form, và form mang số danh tính lúc nó được mở,
// nên lần gửi thứ hai bị từ chối thay vì cấp thêm một token không ai thấy.

const (
	// sendingWithin là quãng mà một nguồn có log mới được gọi là đang gửi. Giờ log cuối do jobs ghi mỗi phút, và đây bằng
	// ngưỡng im lặng mặc định của siem-go.
	sendingWithin = 8 * time.Minute
	// defaultStorageClass là lớp thời hạn điền sẵn khi tạo nguồn, như `siemctl source create`.
	defaultStorageClass = 0
	// smokeSource là nguồn thử của chính siem-go: chỉ đọc.
	smokeSource = "smoke"
)

// sourceListData là dữ liệu của trang /sources.
type sourceListData struct {
	Notice string
	Rows   []sourceRow
	Form   *sourceForm // nil khi người xem không được tạo nguồn
	// Undeclared là địa chỉ đang gửi mà chưa được khai; UndeclaredNotice nói khi không hỏi được.
	Undeclared       []senderRow
	UndeclaredNotice string
	CanWrite         bool
	Choices          []string // nguồn chọn được trong form khai địa chỉ lạ
}

// sourceRow là một nguồn trong danh sách.
type sourceRow struct {
	ID, Parser, Status, LastSeen, Errors, NoClass, Unnamed string
	Format                                                 string
	Bad, FormatBad                                         bool // trạng thái, định dạng cần người xem
	Weak                                                   bool // có khai địa chỉ syslog không mã hoá: danh tính yếu
}

// sourceForm là form tạo hay sửa một nguồn. Sau một lần gửi hỏng, ô chữ mang slot của typed chứ không mang chữ.
type sourceForm struct {
	Action                    string
	Create                    bool
	ID, Timezone, SilentAfter string
	Parsers, Classes          []selectOption
	// Was* là giá trị form đã hiện cho người dùng lúc mở trang sửa. Nút lưu chỉ ghi những trường khác chúng, nên một form
	// mở từ lâu không đè thay đổi người khác vừa làm ở trường người này không đụng tới.
	WasParser, WasTimezone, WasClass, WasSilent string
	// Limit là hạn mức, byte mỗi giây; WasLimit là giá trị form đã hiện.
	Limit, WasLimit string
	NoMask          bool
	WasNoMask       string
}

// selectOption là một mục của ô chọn.
type selectOption struct {
	Value, Label string
	Selected     bool
}

// sourcePageData là dữ liệu của trang một nguồn.
type sourcePageData struct {
	Done, Notice string
	ID           string
	Facts        []sourceFact
	Form         *sourceForm // nil khi người xem không sửa được
	Identities   []identityRow
	Have         int // số danh tính lúc trang dựng, gửi cùng form cấp token
	CanWrite     bool
	Smoke        bool
	Addresses    []addressRow
	AddressForm  *addressForm // nil khi người xem không khai được
	Samples      sourceSamples
}

// sourceSamples là dữ liệu của phần "Gửi log vào" (mẫu sourcesamples.html) ở trang nguồn và trang token.
type sourceSamples struct {
	ID                          string
	Token, Certificate, Address bool                // cách gửi nào được hiện
	Collectors                  []collectors.Sample // bốn tệp mẫu đã thử, nguyên văn
}

// sourceFact là một dòng "nhãn: giá trị" ở đầu trang nguồn.
type sourceFact struct {
	Label, Value, Note string
	Bad                bool
}

// identityRow là một token hay chứng chỉ của nguồn.
type identityRow struct {
	Kind, ID, Created, Status string
	Revocable                 bool // token còn dùng được, và người xem được thu hồi
}

// tokenData là dữ liệu của trang hiện token vừa cấp.
type tokenData struct {
	SourceID, Token, ShortID, Warning string
	Samples                           sourceSamples // chỉ cách gửi bằng token
}

// sourceValues là chữ trên form nguồn, đúng như người dùng gửi.
type sourceValues struct {
	id, parser, timezone, class, silent string
	noMask                              string // ô "không che": rỗng là che
	limit                               string // hạn mức, byte mỗi giây
}

// sourceAttempt là một lần gửi form nguồn không thành: chữ để điền lại và lời báo.
type sourceAttempt struct {
	values, was   sourceValues
	notice        string
	channel, cidr string // của form khai địa chỉ
}

// durationInput viết một ngưỡng như người dùng gõ nó: "8m", "38h", "1h30m", hay rỗng khi không canh.
func durationInput(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	out := d.String()
	if strings.HasSuffix(out, "m0s") {
		out = strings.TrimSuffix(out, "0s")
	}
	if strings.HasSuffix(out, "h0m") {
		out = strings.TrimSuffix(out, "0m")
	}
	return out
}

// valuesOf trả chữ trên form của một nguồn đang lưu.
func valuesOf(info api.SourceInfo) sourceValues {
	noMask := ""
	if !info.MaskSecrets {
		noMask = "on"
	}
	return sourceValues{
		id: info.ID, parser: info.Parser, timezone: info.Timezone, class: strconv.Itoa(info.StorageClass),
		silent: durationInput(info.Silent), noMask: noMask, limit: strconv.FormatInt(info.MaxBytesPerSecond, 10),
	}
}

// settings đổi chữ trên form thành giá trị của nguồn. Lỗi là câu nói với người dùng; giá trị có hợp lệ không (parser,
// múi giờ, ngưỡng tối thiểu) do kho kiểm.
func (v sourceValues) settings() (api.SourceSettings, error) {
	out := api.SourceSettings{ID: v.id, Parser: v.parser, Timezone: strings.TrimSpace(v.timezone), NoMask: v.noMask != ""}
	class, err := strconv.Atoi(v.class)
	if err != nil {
		return out, errors.New("chọn một lớp thời hạn")
	}
	out.StorageClass = class
	if silent := strings.TrimSpace(v.silent); silent != "" {
		d, err := time.ParseDuration(silent)
		if err != nil || d <= 0 {
			return out, errors.New("ngưỡng im lặng viết như 8m, 30m hay 38h, hoặc để trống nếu không canh")
		}
		out.SilentAfter = d
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(v.limit), 10, 64)
	if err != nil || limit <= 0 {
		return out, errors.New("hạn mức là một số nguyên byte mỗi giây, ví dụ 3000000 là 3 MB mỗi giây")
	}
	out.MaxBytesPerSecond = limit
	return out, nil
}

// ago viết một quãng đã qua cho người đọc, tròn tới đơn vị có nghĩa.
func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "chưa đầy một phút trước"
	case d < time.Hour:
		return fmt.Sprintf("%d phút trước", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d giờ trước", int(d/time.Hour))
	}
	return fmt.Sprintf("%d ngày trước", int(d/(24*time.Hour)))
}

// sourceStatus nói một nguồn đang ra sao; bad là cần người xem. Nguồn không còn danh tính nào dùng được thì không gửi
// được gì, dù log cuối còn mới.
func sourceStatus(info api.SourceInfo, now time.Time) (text string, bad bool) {
	active := slices.ContainsFunc(info.Identities, func(i api.SourceIdentity) bool { return i.RevokedAt == nil })
	switch {
	case !active && len(info.Identities) == 0:
		return "chưa có token hay chứng chỉ", false
	case !active:
		return "đã thu hồi hết", false
	case info.LastSeen == nil:
		return "chưa gửi lần nào", false
	}
	switch since := now.Sub(*info.LastSeen); {
	case since <= sendingWithin:
		return "đang gửi", false
	case info.Silent > 0 && since > info.Silent:
		return "im, quá ngưỡng " + durationInput(info.Silent), true
	}
	return "không im quá ngưỡng", false
}

// formatText viết trạng thái định dạng mà jobs ghi; nguồn chưa được xét (vừa tạo, đã nghỉ, hay nguồn thử) là "—".
func formatText(info api.SourceInfo) string {
	return cmp.Or(info.Format, "—")
}

// errorText viết tỉ lệ sự kiện hỏng của một nguồn trong 24 giờ.
func errorText(info api.SourceInfo) (text string, bad bool) {
	switch e := info.Errors; {
	case e == nil:
		return "không đếm được", false
	case e.Events == 0:
		return "chưa có sự kiện", false
	case e.Broken == 0:
		return fmt.Sprintf("0 trên %d sự kiện", e.Events), false
	default:
		text = fmt.Sprintf("%d trên %d sự kiện (%s%%)", e.Broken, e.Events, percent(e.Broken, e.Events))
		if e.Kind != "" {
			text += ", hay gặp nhất: " + e.Kind
		}
		return text, true
	}
}

// noClassText viết số sự kiện đọc được mà chưa có lớp OCSF của một nguồn trong 24 giờ. Đó không phải lỗi nên không bao
// giờ tô đậm; nó đứng riêng cạnh số hỏng để số hỏng chỉ nói về dòng hỏng thật (ADR-0050).
func noClassText(info api.SourceInfo) string {
	switch e := info.Errors; {
	case e == nil:
		return "không đếm được"
	case e.Events == 0:
		return "chưa có sự kiện"
	case e.NoClass == 0:
		return fmt.Sprintf("0 trên %d sự kiện", e.Events)
	default:
		return fmt.Sprintf("%d trên %d sự kiện (%s%%)", e.NoClass, e.Events, percent(e.NoClass, e.Events))
	}
}

// percent viết part trên whole theo phần trăm, một chữ số lẻ. Phần khác 0 mà làm tròn ra 0 thì viết "dưới 0.1": "0%" bên
// cạnh một số khác 0 làm người đọc tưởng không có gì.
func percent(part, whole uint64) string {
	p := 100 * float64(part) / float64(whole)
	if p < 0.1 {
		return "dưới 0.1"
	}
	return strconv.FormatFloat(p, 'f', 1, 64)
}

// unnamedText viết số lô HTTP không có mã lô trong bảy ngày.
func unnamedText(info api.SourceInfo) string {
	if info.Batches == 0 {
		return "không có lô HTTP nào"
	}
	return fmt.Sprintf("%d trên %d lô", info.Unnamed, info.Batches)
}

// unnamedNote nói hậu quả của việc gửi không có mã lô, và rỗng khi mọi lô đều có mã. Ghi chú đi cùng ô của nó ngay lúc
// dựng, không gán sau theo vị trí trong danh sách: chèn thêm một ô phía trước thì ghi chú đã từng nhảy sang ô khác.
func unnamedNote(info api.SourceInfo) string {
	if info.Unnamed == 0 {
		return ""
	}
	return "Lô HTTP không có header Idempotency-Key: nếu siem-go đã nhận mà bên gửi không thấy câu trả lời " +
		"và gửi lại, log vào kho hai lần."
}

// maskFact là dòng "Che bí mật" của trang một nguồn. Lời nào về việc che cũng phải nói nó che theo mẫu, để không ai tin
// rằng kho không còn bí mật nào.
func maskFact(on bool) sourceFact {
	if !on {
		return sourceFact{
			Label: "Che mật khẩu, token", Value: "đã tắt", Bad: true,
			Note: "Mật khẩu và token trong dòng log của nguồn này được lưu nguyên, ai tìm cũng thấy.",
		}
	}
	return sourceFact{
		Label: "Che mật khẩu, token", Value: "đang che",
		Note: "Che theo mẫu, không phải che hết: bí mật viết dạng lạ hay đã mã hoá thì vẫn vào kho.",
	}
}

// limitFact là dòng "Hạn mức" của trang một nguồn. Câu về HTTP ở đây vì số byte một mình không nói nó đếm ở đâu: có ba bản
// ingest thì mỗi bản cho một phần ba.
func limitFact(info api.SourceInfo) sourceFact {
	value := bytesText(info.MaxBytesPerSecond) + " mỗi giây"
	if info.ApproxEPS > 0 {
		value += ", khoảng " + grouped(info.ApproxEPS) + " sự kiện mỗi giây"
	}
	return sourceFact{
		Label: "Hạn mức", Value: value,
		Note: "Đếm byte sau khi giải nén. Gửi HTTP: đây là tổng của mọi bản ingest; vượt thì bên gửi nhận 429 và phải gửi lại.",
	}
}

// hitsFact là dòng "Chạm hạn mức". Chỉ số gói UDP đã mất là cần người xem ngay: mọi lần chạm khác thì bên gửi được bảo gửi lại.
func hitsFact(info api.SourceInfo) sourceFact {
	f := sourceFact{Label: "Chạm hạn mức, 24 giờ", Value: "không lần nào"}
	if info.QuotaHits > 0 {
		f.Value = grouped(info.QuotaHits) + " lần"
	}
	if info.QuotaDropped > 0 {
		f.Value, f.Bad = f.Value+"; "+grouped(info.QuotaDropped)+" gói UDP đã mất", true
	}
	return f
}

// bytesText viết một số byte theo đơn vị thập phân, tối đa hai chữ số lẻ: 2000000 là "2 MB", 2500000 là "2,5 MB". Hạn mức
// được khai bằng số thập phân nên ở đây không dùng MiB.
func bytesText(n int64) string {
	unit, name := 1e3, "KB"
	switch {
	case n >= 1e9:
		unit, name = 1e9, "GB"
	case n >= 1e6:
		unit, name = 1e6, "MB"
	}
	v := strings.TrimSuffix(strings.TrimRight(strconv.FormatFloat(float64(n)/unit, 'f', 2, 64), "0"), ".")
	return strings.Replace(v, ".", ",", 1) + " " + name
}

// grouped viết một số không âm theo lối Việt, chấm giữa mỗi ba chữ số: 10000 là "10.000".
func grouped(n int64) string {
	out := strconv.FormatInt(n, 10)
	for i := len(out) - 3; i > 0; i -= 3 {
		out = out[:i] + "." + out[i:]
	}
	return out
}

// sourceForms dựng form tạo (info nil) hay sửa của một nguồn từ chữ values và các lựa chọn của bản cài. Giá trị đang
// chọn mà bản cài không còn khai vẫn có trong ô, để bấm lưu không đổi nó lúc nào không hay.
func sourceForms(opts api.SourceOptions, values, was sourceValues, create bool) *sourceForm {
	form := &sourceForm{
		Action: "/sources", Create: create, ID: values.id, Timezone: values.timezone, SilentAfter: values.silent,
		WasParser: was.parser, WasTimezone: was.timezone, WasClass: was.class, WasSilent: was.silent,
		NoMask: values.noMask != "", WasNoMask: was.noMask, Limit: values.limit, WasLimit: was.limit,
	}
	if !create {
		form.Action = "/sources/" + url.PathEscape(was.id)
	}
	parsers := slices.Sorted(slices.Values(opts.Parsers))
	if values.parser != "" && !slices.Contains(parsers, values.parser) {
		parsers = append(parsers, values.parser)
	}
	if create {
		// Không chọn sẵn parser nào: chọn nhầm thì log vào kho sai dạng mà không ai biết.
		form.Parsers = append(form.Parsers, selectOption{Label: "— chọn parser —", Selected: values.parser == ""})
	}
	for _, p := range parsers {
		form.Parsers = append(form.Parsers, selectOption{Value: p, Label: p, Selected: p == values.parser})
	}
	declared := slices.Sorted(maps.Keys(opts.Classes))
	if class, err := strconv.Atoi(values.class); err == nil && !slices.Contains(declared, class) {
		declared = append(declared, class)
	}
	for _, class := range declared {
		label := "lớp " + strconv.Itoa(class)
		if days, ok := opts.Classes[class]; ok {
			label += ", giữ " + strconv.Itoa(days) + " ngày"
		}
		value := strconv.Itoa(class)
		form.Classes = append(form.Classes, selectOption{Value: value, Label: label, Selected: value == values.class})
	}
	return form
}

// echoed đổi mọi ô chữ của form thành slot của typed và trả các typed đó, cho một form vừa gửi mà không thành.
func (f *sourceForm) echoed() []typed {
	id, zone, silent, limit := newTyped(f.ID), newTyped(f.Timezone), newTyped(f.SilentAfter), newTyped(f.Limit)
	f.ID, f.Timezone, f.SilentAfter, f.Limit = id.slot, zone.slot, silent.slot, limit.slot
	return []typed{id, zone, silent, limit}
}

// sourceFailed trả trang cho một việc trên nguồn không làm được mà không có chữ nào phải giữ.
func (s *Site) sourceFailed(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) {
	if refused := refusal(err); refused != nil && refused.Status() == http.StatusNotFound {
		s.render(w, r, http.StatusNotFound, s.pages.message,
			view{Title: "Không có", Who: who, Data: "Không có nguồn, token hay địa chỉ này."})
		return
	}
	s.ruleFailed(w, r, who, err)
}

// sourceList là GET /sources.
func (s *Site) sourceList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showSources(w, r, who, http.StatusOK, nil)
}

// showSources trả trang danh sách với mã status. at khác nil là một lần tạo không thành.
func (s *Site) showSources(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, at *sourceAttempt) {
	by := actor(w, r, who)
	list, err := s.sources.List(r.Context(), by)
	if err != nil {
		s.sourceFailed(w, r, who, err)
		return
	}
	data := sourceListData{CanWrite: who.Allows(auth.SourcesWrite) && who.Scope.All()}
	now := time.Now()
	// Không hỏi được thì trang vẫn ra, chỉ nói là không biết: danh sách nguồn quan trọng hơn.
	if senders, err := s.sources.Undeclared(r.Context(), by); err != nil {
		data.UndeclaredNotice = "Không hỏi được địa chỉ nào đang gửi mà chưa được khai."
	} else {
		data.Undeclared = senderRows(senders, now)
	}
	for _, info := range list {
		row := sourceRow{ID: info.ID, Parser: info.Parser, Unnamed: unnamedText(info), LastSeen: "—", Weak: info.WeakIdentity}
		if info.ID != smokeSource {
			data.Choices = append(data.Choices, info.ID)
		}
		var broken bool
		row.Status, row.Bad = sourceStatus(info, now)
		row.NoClass = noClassText(info)
		row.Errors, broken = errorText(info)
		row.Bad = row.Bad || broken
		row.Format, row.FormatBad = formatText(info), info.FormatBad
		if info.LastSeen != nil {
			row.LastSeen = ago(now.Sub(*info.LastSeen))
		}
		data.Rows = append(data.Rows, row)
	}
	var echoes []typed
	// Ghi nguồn đòi xem được mọi nguồn: người bị giới hạn thì không thấy form, thay vì thấy rồi bị từ chối.
	if data.CanWrite {
		opts, err := s.sources.Options(r.Context())
		if err != nil {
			s.sourceFailed(w, r, who, err)
			return
		}
		values := sourceValues{
			timezone: "UTC", class: strconv.Itoa(defaultStorageClass), silent: durationInput(opts.DefaultSilentAfter),
			limit: strconv.FormatInt(opts.DefaultMaxBytesPerSecond, 10),
		}
		if at != nil {
			values, data.Notice = at.values, at.notice
		}
		data.Form = sourceForms(opts, values, sourceValues{}, true)
		if at != nil {
			echoes = data.Form.echoed()
		}
	}
	s.render(w, r, status, s.pages.sources, view{Title: "Nguồn", Who: who, Data: data}, echoes...)
}

// postedValues đọc các ô của form nguồn; prefix "was_" là các ô ẩn mang giá trị lúc mở trang.
func postedValues(r *http.Request, prefix string) sourceValues {
	return sourceValues{
		id: r.PostForm.Get(prefix + "id"), parser: r.PostForm.Get(prefix + "parser"),
		timezone: r.PostForm.Get(prefix + "timezone"), class: r.PostForm.Get(prefix + "class"),
		silent: r.PostForm.Get(prefix + "silent_after"), noMask: r.PostForm.Get(prefix + "no_mask"),
		limit: r.PostForm.Get(prefix + "max_bytes_per_second"),
	}
}

// refusedSource đổi lời từ chối của một lần lưu thành mã và câu báo trên form; ok = false là đã trả trang khác.
func (s *Site) refusedSource(w http.ResponseWriter, r *http.Request, who auth.Principal, err error) (status int, notice string, ok bool) {
	refused := refusal(err)
	switch {
	case refused == nil || refused.Status() == http.StatusForbidden || refused.Status() == http.StatusNotFound:
		s.sourceFailed(w, r, who, err)
		return 0, "", false
	case refused.Status() >= http.StatusInternalServerError:
		w.Header().Set("Retry-After", retryAfter)
		return refused.Status(), unavailable(err), true
	}
	return refused.Status(), "Chưa lưu: " + refused.Detail(), true
}

// sourceCreate là POST /sources.
func (s *Site) sourceCreate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không tạo được nguồn") {
		return
	}
	values := postedValues(r, "")
	in, err := values.settings()
	if err != nil {
		s.showSources(w, r, who, http.StatusBadRequest, &sourceAttempt{values: values, notice: "Chưa lưu: " + err.Error() + "."})
		return
	}
	if err := s.sources.Create(r.Context(), actor(w, r, who), in); err != nil {
		if status, notice, ok := s.refusedSource(w, r, who, err); ok {
			s.showSources(w, r, who, status, &sourceAttempt{values: values, notice: notice})
		}
		return
	}
	http.Redirect(w, r, "/sources/"+url.PathEscape(in.ID)+"?created=1", http.StatusSeeOther)
}

// sourcePage là GET /sources/{id}.
func (s *Site) sourcePage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showSource(w, r, who, r.PathValue("id"), http.StatusOK, nil)
}

// showSource trả trang của nguồn id với mã status. at khác nil là một việc vừa gửi mà không làm được.
func (s *Site) showSource(w http.ResponseWriter, r *http.Request, who auth.Principal, id string, status int,
	at *sourceAttempt,
) {
	info, err := s.sources.Get(r.Context(), actor(w, r, who), id)
	if err != nil {
		s.sourceFailed(w, r, who, err)
		return
	}
	zone, now := localtime.Zone(who.TimeZone), time.Now()
	canWrite := who.Allows(auth.SourcesWrite) && who.Scope.All()
	data := sourcePageData{
		ID: info.ID, Have: len(info.Identities), CanWrite: canWrite, Smoke: info.ID == smokeSource,
	}
	switch query := r.URL.Query(); {
	case query.Has("created"):
		data.Done = "Đã tạo nguồn. Cấp token cho nó ở dưới."
	case query.Has("saved"):
		data.Done = "Đã lưu. siem-go dùng giá trị mới sau vài giây."
	case query.Has("revoked"):
		data.Done = "Đã thu hồi. Token đó không gửi được nữa."
	case query.Get("address") == "added":
		data.Done = "Đã khai. siem-go dùng địa chỉ này sau vài giây. Đây là danh tính yếu."
	case query.Get("address") == "removed":
		data.Done = "Đã bỏ khai. Kết nối đang mở từ địa chỉ đó bị đóng ở bản ghi kế tiếp."
	}
	statusText, silentBad := sourceStatus(info, now)
	errorsText, errorsBad := errorText(info)
	last := "chưa lần nào"
	if info.LastSeen != nil {
		last = localtime.Format(*info.LastSeen, zone) + " (" + ago(now.Sub(*info.LastSeen)) + ")"
	}
	watch := "không canh"
	if info.Silent > 0 {
		watch = "báo khi im quá " + durationInput(info.Silent)
	}
	data.Facts = []sourceFact{
		{Label: "Trạng thái", Value: statusText, Bad: silentBad},
		{Label: "Log cuối vào kho", Value: last, Note: "Cập nhật mỗi phút."},
		{Label: "Canh im lặng", Value: watch},
		limitFact(info),
		hitsFact(info),
		{Label: "Sự kiện đọc không ra, 24 giờ", Value: errorsText, Bad: errorsBad},
		{Label: "Sự kiện chưa có lớp OCSF, 24 giờ", Value: noClassText(info), Note: "Đọc được nhưng chưa được xếp vào lớp nào, nên không phải lỗi."},
		{Label: "Gửi không có mã lô, 7 ngày", Value: unnamedText(info), Note: unnamedNote(info)},
		{Label: "Tạo lúc", Value: localtime.Format(info.CreatedAt, zone)},
		maskFact(info.MaskSecrets),
		{Label: "Định dạng log", Value: formatText(info), Bad: info.FormatBad, Note: "So một giờ vừa qua với bảy ngày trước, 5 phút một lần."},
	}
	if info.Dropped > 0 || info.Sampled > 0 {
		data.Facts = append(data.Facts, sourceFact{
			Label: "Parser không giữ, 7 ngày",
			Value: fmt.Sprintf("%d dòng bỏ, %d dòng loại khi lấy mẫu", info.Dropped, info.Sampled),
			Note:  "Do bước drop và sample trong tệp parser. Những dòng này không vào kho.",
		})
	}
	if info.WeakIdentity {
		data.Facts = append(data.Facts, sourceFact{
			Label: "Danh tính", Value: "có nhận danh tính yếu (theo địa chỉ gửi)", Bad: true,
			Note: "Log syslog không mã hoá từ địa chỉ đã khai cũng vào nguồn này. Địa chỉ giả được, nên đừng coi nó là bằng chứng ai gửi.",
		})
	}
	data.Addresses = addressRows(info.Addresses, zone)
	data.Samples = samplesFor(info.ID, info.Identities, len(info.Addresses))
	for _, identity := range info.Identities {
		row := identityRow{
			Kind: identity.Kind, ID: identity.ID, Created: localtime.Format(identity.CreatedAt, zone), Status: "dùng được",
			Revocable: canWrite && !data.Smoke && identity.Kind == "token" && identity.RevokedAt == nil,
		}
		if identity.RevokedAt != nil {
			row.Status = "thu hồi lúc " + localtime.Format(*identity.RevokedAt, zone)
		}
		data.Identities = append(data.Identities, row)
	}
	var echoes []typed
	values := valuesOf(info)
	was := values
	if canWrite && !data.Smoke {
		var channel, cidr string
		if at != nil {
			channel, cidr = at.channel, at.cidr
		}
		data.AddressForm = newAddressForm(channel, cidr)
		if cidr != "" {
			kept := newTyped(cidr)
			data.AddressForm.CIDR = kept.slot
			echoes = append(echoes, kept)
		}
	}
	if at != nil {
		data.Notice = at.notice
		if at.was.id != "" { // lần gửi hỏng của form sửa: giữ chữ đã gõ
			values, was = at.values, at.was
		}
	}
	if canWrite && !data.Smoke {
		opts, err := s.sources.Options(r.Context())
		if err != nil {
			s.sourceFailed(w, r, who, err)
			return
		}
		data.Form = sourceForms(opts, values, was, false)
		if at != nil && at.was.id != "" {
			echoes = append(echoes, data.Form.echoed()...)
		}
	}
	s.render(w, r, status, s.pages.source, view{Title: "Nguồn " + info.ID, Who: who, Data: data}, echoes...)
}

// sourceUpdate là POST /sources/{id}.
func (s *Site) sourceUpdate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không sửa được nguồn") {
		return
	}
	id := r.PathValue("id")
	values, was := postedValues(r, ""), postedValues(r, "was_")
	// Tên nguồn chỉ lấy từ địa chỉ: form không đổi được tên, và một ô id giả không trỏ việc sang nguồn khác.
	values.id, was.id = id, id
	fail := func(status int, notice string) {
		s.showSource(w, r, who, id, status, &sourceAttempt{values: values, was: was, notice: notice})
	}
	in, err := values.settings()
	if err != nil {
		fail(http.StatusBadRequest, "Chưa lưu: "+err.Error()+".")
		return
	}
	before, err := was.settings()
	if err != nil {
		fail(http.StatusBadRequest, "Chưa lưu: trang này đã cũ, tải lại rồi sửa lại.")
		return
	}
	if err := s.sources.Update(r.Context(), actor(w, r, who), before, in); err != nil {
		if status, notice, ok := s.refusedSource(w, r, who, err); ok {
			fail(status, notice)
		}
		return
	}
	http.Redirect(w, r, "/sources/"+url.PathEscape(id)+"?saved=1", http.StatusSeeOther)
}

// samplesFor chọn cách gửi theo loại nguồn, tức theo danh tính nguồn đang dùng được (LLD 10 mục 3.12): còn token thì
// mẫu HTTPS, còn chứng chỉ thì syslog TLS, đã khai địa chỉ (addresses > 0) thì syslog không mã hoá. Nguồn chưa có gì
// thì hiện cả ba, vì chưa biết người dùng định gửi bằng cách nào. Danh tính đã thu hồi không tính.
func samplesFor(id string, identities []api.SourceIdentity, addresses int) sourceSamples {
	out := sourceSamples{ID: id, Address: addresses > 0, Collectors: collectors.Samples()}
	for _, identity := range identities {
		switch {
		case identity.RevokedAt != nil:
		case identity.Kind == "token":
			out.Token = true
		case identity.Kind == "cert":
			out.Certificate = true
		}
	}
	if !out.Token && !out.Certificate && !out.Address {
		out.Token, out.Certificate, out.Address = true, true, true
	}
	return out
}

// sourceToken là POST /sources/{id}/tokens: cấp một token và hiện nó trong chính phản hồi này.
func (s *Site) sourceToken(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxForm, "Không cấp được token") {
		return
	}
	id := r.PathValue("id")
	have, err := strconv.Atoi(r.PostForm.Get("have"))
	if err != nil || have < 0 {
		s.message(w, r, http.StatusBadRequest, "Không cấp được token", "Form không hợp lệ: tải lại trang nguồn rồi bấm lại.")
		return
	}
	token, short, err := s.sources.CreateToken(r.Context(), actor(w, r, who), id, have)
	if token == "" {
		refused := refusal(err)
		switch {
		case errors.Is(err, api.ErrSourceStale):
			s.showSource(w, r, who, id, http.StatusConflict, &sourceAttempt{notice: "Chưa cấp token nào: form này đã gửi rồi, " +
				"hoặc vừa có người cấp token. Token đã cấp không xem lại được; nếu bạn chưa chép nó, thu hồi rồi cấp cái mới."})
		case refused != nil && refused.Status() == http.StatusConflict:
			s.showSource(w, r, who, id, http.StatusConflict, &sourceAttempt{notice: "Chưa cấp token: " + refused.Detail()})
		default:
			s.sourceFailed(w, r, who, err)
		}
		return
	}
	data, status := tokenData{
		SourceID: id, Token: token, ShortID: short,
		Samples: sourceSamples{ID: id, Token: true, Collectors: collectors.Samples()},
	}, http.StatusOK
	if err != nil {
		// Không biết đã ghi hay chưa: vẫn phải hiện, vì nếu đã ghi thì không ai lấy lại được token.
		status = http.StatusServiceUnavailable
		data.Warning = "Không chắc token đã được ghi. Chép nó, rồi mở trang nguồn: thấy mã " + short +
			" trong danh sách thì token dùng được, không thấy thì bỏ và cấp cái mới."
	}
	s.render(w, r, status, s.pages.token, view{Title: "Token mới của " + id, Who: who, Data: data})
}

// sourceRevoke là POST /sources/{id}/tokens/{token}/revoke.
func (s *Site) sourceRevoke(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id := r.PathValue("id")
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := s.sources.RevokeToken(ctx, actor(w, r, who), id, r.PathValue("token")); err != nil {
		s.sourceFailed(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/sources/"+url.PathEscape(id)+"?revoked=1", http.StatusSeeOther)
}
