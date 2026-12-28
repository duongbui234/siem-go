package web

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang ngoại lệ (LLD 09 mục 3.10): /exceptions và form tạo từ một cảnh báo. Quyền, phạm vi nguồn, kiểm toán và lời từ
// chối là của api.ExceptionDesk, chung với REST.

const (
	// maxExceptionForm là trần thân form tạo ngoại lệ: điều kiện tối đa 4 KiB mã hoá kiểu form dài gấp ba, cộng lý do.
	maxExceptionForm = 32 << 10
	// defaultExceptionDays là hạn điền sẵn. Ngắn để ngoại lệ quên mất thì tự hết; người tạo đổi được tới một năm.
	defaultExceptionDays = 30
	maxExceptionDays     = 365
	// soon là quãng còn lại mà dưới đó ngoại lệ đứng đầu danh sách.
	soon = 14 * 24 * time.Hour
	// previewRows là số cảnh báo bị chặn nhiều nhất được liệt kê; số tổng vẫn nói đủ.
	previewRows = 50
)

// noteTexts đổi lời nhắc của điều kiện dựng sẵn sang tiếng Việt; %s là tên trường.
var noteTexts = map[api.NoteKind]string{
	api.NoteCut:    "Giá trị của %s trên cảnh báo đã bị cắt, nên điều kiện chỉ so phần đầu: mọi giá trị cùng phần đầu cũng bị chặn.",
	api.NoteCase:   "Điều kiện không phân biệt hoa thường: tên chỉ khác hoa thường cũng bị chặn.",
	api.NoteNumber: "Giá trị của %s là một số và điều kiện so theo số, nên cách viết khác của số đó (như thêm số 0 ở đầu) cũng bị chặn.",
	api.NoteEmpty:  "%s rỗng: mọi lần khớp không rõ %[1]s cũng bị chặn.",
}

// draftTexts nói vì sao không dựng sẵn được điều kiện; %s là trường gây ra.
var draftTexts = map[api.DraftProblem]string{
	api.DraftNoEntity:    "Cảnh báo này không có thực thể, nên không dựng được điều kiện. Muốn im cả luật thì tạm dừng nó.",
	api.DraftRuleBroken:  "Bản đang lưu của luật không đọc được. Sửa luật trước.",
	api.DraftRuleChanged: "Luật không còn gom theo %s như lúc ra cảnh báo này, nên tự viết điều kiện theo cách gom mới.",
	api.DraftUnreadable: "Giá trị của %s có byte không đọc được và kho cảnh báo đã thay nó, nên điều kiện dựng từ đây sẽ không bao " +
		"giờ khớp. Tự viết điều kiện theo phần đọc được, ví dụ %[1]s STARTSWITH \"…\".",
	api.DraftInexact: "Không viết được giá trị của cảnh báo này thành một điều kiện đúng. Tự viết điều kiện.",
}

// exceptionListData là dữ liệu của trang danh sách ngoại lệ.
type exceptionListData struct {
	Done     string
	Rows     []exceptionRow
	CanWrite bool
}

// exceptionRow là một dòng của danh sách.
type exceptionRow struct {
	ID, RuleID, Condition, Reason, Author, Expires, Status, Hits, LastHit string
	Soon, Active, Stale                                                   bool
}

// exceptionFormData là dữ liệu của form tạo ngoại lệ từ một cảnh báo.
type exceptionFormData struct {
	AlertID, RuleID, RuleName string
	Entity                    []string
	Problem, Notice           string
	Notes                     []string
	// Built: điều kiện có ký tự giấu mặt nên chỉ đọc, và máy chủ dựng lại nó lúc gửi. Đi qua ô chữ thì người đọc không
	// thấy ký tự đó, còn đi qua bộ lọc thì điều kiện được lưu thành chữ ⟨U+…⟩ và không khớp gì.
	Built     bool
	Condition string // chữ chỉ đọc khi Built, không thì slot của chữ trong ô
	Reason    string // slot của chữ vừa gõ
	Days      int
	MaxDays   int
	Preview   *previewData
	Previewed string // băm của điều kiện mà Preview được tính trên
}

// previewData là bảng "ngoại lệ này sẽ chặn gì".
type previewData struct {
	Summary, Unseen string
	Rows            []previewRow
	More            int // số cảnh báo bị chặn không liệt kê
}

// previewRow là một cảnh báo sẽ bị chặn.
type previewRow struct {
	Href, Created, Count string
	Entity               []string
}

// exceptionDraftForm là những gì người dùng đang có trên form, giữa hai lần gửi.
type exceptionDraftForm struct {
	condition, reason string
	days              int
	notice            string
	check             bool // điều kiện đã gửi lên khác điều kiện đã xem trước
}

// fingerprint tóm tắt một điều kiện, để biết bảng xem trước trên trang có phải của điều kiện đang gửi không. Không phải
// phép kiểm quyền: người gửi form giả được nó, và chỉ tự bỏ bảng xem trước của mình.
func fingerprint(condition string) string {
	sum := sha256.Sum256([]byte(condition))
	return hex.EncodeToString(sum[:8])
}

// exceptionList là GET /exceptions.
func (s *Site) exceptionList(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	list, err := s.exceptions.List(r.Context(), actor(w, r, who))
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	zone, now := localtime.Zone(who.TimeZone), time.Now()
	// rank xếp: đang bật sắp hết hạn, rồi đang bật, rồi đã hết.
	rank := func(e api.ExceptionInfo) int {
		switch {
		case !e.Active:
			return 2
		case e.ExpiresAt.Sub(now) < soon:
			return 0
		}
		return 1
	}
	slices.SortStableFunc(list, func(a, b api.ExceptionInfo) int {
		if d := cmp.Compare(rank(a), rank(b)); d != 0 || rank(a) != 0 {
			return d
		}
		return a.ExpiresAt.Compare(b.ExpiresAt)
	})
	data := exceptionListData{CanWrite: who.Allows(auth.ExceptionsWrite)}
	switch query := r.URL.Query(); {
	case query.Has("created"):
		data.Done = "Đã tạo ngoại lệ. Từ lần chạy kế, lần khớp qua điều kiện chỉ thành tín hiệu, không thành cảnh báo."
	case query.Has("disabled"):
		data.Done = "Đã tắt ngoại lệ."
	}
	for _, e := range list {
		row := exceptionRow{
			ID: e.ExceptionID.String(), RuleID: e.RuleID, Condition: e.Condition, Reason: e.Reason, Author: e.CreatedBy,
			Expires: localtime.Format(e.ExpiresAt, zone), Hits: strconv.FormatInt(e.Hits, 10), Active: e.Active, Stale: e.Stale,
		}
		if e.LastHitAt != nil {
			row.LastHit = localtime.Format(*e.LastHitAt, zone)
		}
		switch {
		case e.DisabledAt != nil:
			row.Status = "đã tắt bởi " + e.DisabledBy + " lúc " + localtime.Format(*e.DisabledAt, zone)
		case !e.Active:
			row.Status = "đã hết hạn"
		default:
			left := e.ExpiresAt.Sub(now)
			row.Soon = left < soon
			row.Status = fmt.Sprintf("đang bật, còn %d ngày", int(math.Ceil(left.Hours()/24)))
		}
		data.Rows = append(data.Rows, row)
	}
	s.render(w, r, http.StatusOK, s.pages.exceptions, view{Title: "Ngoại lệ", Who: who, Data: data})
}

// exceptionAlert đọc cảnh báo mã id trong phạm vi của who cho form tạo ngoại lệ. false là đã trả lời.
func (s *Site) exceptionAlert(w http.ResponseWriter, r *http.Request, who auth.Principal, id string) (alert.Alert, bool) {
	if !alertIDRe.MatchString(id) || !who.Allows(auth.AlertsRead) {
		s.noAlert(w, r, who)
		return alert.Alert{}, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	a, err := s.alerts.Get(ctx, who.Scope, id)
	switch {
	case errors.Is(err, alert.ErrNotFound):
		s.noAlert(w, r, who)
	case err != nil:
		s.failed(w, r, err)
	default:
		return a, true
	}
	return alert.Alert{}, false
}

// exceptionNew là GET /new-exception?alert=…: form điền sẵn từ cảnh báo, kèm bảng xem trước.
func (s *Site) exceptionNew(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	a, ok := s.exceptionAlert(w, r, who, r.URL.Query().Get("alert"))
	if !ok {
		return
	}
	draft, err := s.exceptions.Draft(r.Context(), actor(w, r, who), a)
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	s.showExceptionForm(w, r, who, http.StatusOK, a, draft, exceptionDraftForm{condition: draft.Condition, days: defaultExceptionDays})
}

// exceptionCreate là POST /exceptions. Nút "xem" chỉ tính bảng xem trước; nút "tạo" lưu, nhưng chỉ khi bảng đang hiện
// đúng là của điều kiện đang gửi.
func (s *Site) exceptionCreate(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	if !s.readForm(w, r, maxExceptionForm, "Không tạo được ngoại lệ") {
		return
	}
	a, ok := s.exceptionAlert(w, r, who, r.PostForm.Get("alert"))
	if !ok {
		return
	}
	by := actor(w, r, who)
	draft, err := s.exceptions.Draft(r.Context(), by, a)
	if err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	form := exceptionDraftForm{condition: lf(r.PostForm.Get("condition")), reason: lf(r.PostForm.Get("reason"))}
	if r.PostForm.Get("built") != "" {
		form.condition = draft.Condition
	}
	form.days, err = strconv.Atoi(r.PostForm.Get("days"))
	if err != nil || form.days < 1 || form.days > maxExceptionDays {
		form.days = defaultExceptionDays
		form.notice = fmt.Sprintf("Chưa tạo: hạn phải là số ngày từ 1 tới %d.", maxExceptionDays)
		s.showExceptionForm(w, r, who, http.StatusBadRequest, a, draft, form)
		return
	}
	switch {
	case r.PostForm.Get("do") != "create":
		s.showExceptionForm(w, r, who, http.StatusOK, a, draft, form)
		return
	case r.PostForm.Get("previewed") != fingerprint(form.condition):
		form.check = true
		form.notice = "Chưa tạo: điều kiện khác với lần xem trước. Xem lại bảng dưới đây rồi bấm Tạo lần nữa."
		s.showExceptionForm(w, r, who, http.StatusOK, a, draft, form)
		return
	}
	_, err = s.exceptions.Create(r.Context(), by, api.ExceptionInput{
		RuleID: a.RuleID, Condition: form.condition, Reason: form.reason,
		ExpiresAt: time.Now().Add(time.Duration(form.days) * 24 * time.Hour),
	})
	if err == nil {
		http.Redirect(w, r, "/exceptions?created=1", http.StatusSeeOther)
		return
	}
	refused := refusal(err)
	if refused == nil || refused.Status() == http.StatusForbidden {
		s.ruleFailed(w, r, who, err)
		return
	}
	form.notice = "Chưa tạo: " + refused.Detail()
	if refused.Status() >= http.StatusInternalServerError {
		w.Header().Set("Retry-After", retryAfter)
		form.notice = unavailable(err)
	}
	s.showExceptionForm(w, r, who, refused.Status(), a, draft, form)
}

// showExceptionForm trả form tạo ngoại lệ cho cảnh báo a với mã status, cùng bảng xem trước của điều kiện trong form.
func (s *Site) showExceptionForm(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, a alert.Alert,
	draft api.ExceptionDraft, form exceptionDraftForm,
) {
	zone := localtime.Zone(who.TimeZone)
	data := exceptionFormData{
		AlertID: a.ID, RuleID: a.RuleID, RuleName: a.RuleName, Entity: entities(a), Notice: form.notice,
		Built: strings.ContainsFunc(draft.Condition, hidden), Days: form.days, MaxDays: maxExceptionDays,
	}
	if draft.Problem != "" {
		data.Problem = draftTexts[draft.Problem]
		if strings.Contains(data.Problem, "%") {
			data.Problem = fmt.Sprintf(data.Problem, draft.Field)
		}
	}
	for _, n := range draft.Notes {
		text := noteTexts[n.Kind]
		if strings.Contains(text, "%") {
			text = fmt.Sprintf(text, n.Field)
		}
		data.Notes = append(data.Notes, text)
	}
	condition, reason := newTyped(form.condition), newTyped(form.reason)
	data.Condition, data.Reason = condition.slot, reason.slot
	if data.Built {
		data.Condition, condition = form.condition, typed{}
	}
	if form.condition != "" {
		preview, err := s.exceptions.Preview(r.Context(), actor(w, r, who), a.RuleID, form.condition)
		switch {
		case err == nil:
			data.Preview, data.Previewed = previewOf(preview, zone), fingerprint(form.condition)
		case refusal(err) == nil || refusal(err).Status() >= http.StatusInternalServerError:
			s.failed(w, r, err)
			return
		default:
			data.Notice = "Điều kiện chưa dùng được: " + refusal(err).Detail()
			if r.Method == http.MethodPost {
				status = refusal(err).Status()
			}
		}
	}
	s.render(w, r, status, s.pages.newException, view{Title: "Tạo ngoại lệ", Who: who, Data: data}, condition, reason)
}

// previewOf đổi kết quả xem trước thành bảng của trang, giờ theo múi zone.
func previewOf(p api.ExceptionPreview, zone *time.Location) *previewData {
	out := &previewData{}
	if len(p.Unseen) > 0 {
		out.Unseen = "Điều kiện nhắc " + strings.Join(p.Unseen, ", ") + ", mà cảnh báo không giữ trường đó, nên không xem trước " +
			"được. Lúc chạy nó vẫn được xét trên từng sự kiện."
		return out
	}
	atLeast := ""
	if p.Capped {
		atLeast = "ít nhất "
	}
	out.Summary = fmt.Sprintf("Trong %d ngày qua luật có %s%d cảnh báo; điều kiện này khớp %s%d cái.", p.Days, atLeast, p.Checked,
		atLeast, len(p.Blocked))
	shown := p.Blocked
	if len(shown) > previewRows {
		shown, out.More = shown[:previewRows], len(p.Blocked)-previewRows
	}
	for _, a := range shown {
		out.Rows = append(out.Rows, previewRow{
			Href: "/alerts/" + a.ID, Created: localtime.Format(a.CreatedAt, zone), Count: strconv.FormatInt(a.EventCount, 10),
			Entity: entities(a),
		})
	}
	return out
}

// exceptionDisable là POST /exceptions/{id}/disable.
func (s *Site) exceptionDisable(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id, ok := parseID(r.PathValue("id"))
	if !ok {
		id = uuid.Nil // không phải mã nào: bàn làm việc trả 404
	}
	if err := s.exceptions.Disable(r.Context(), actor(w, r, who), id); err != nil {
		s.ruleFailed(w, r, who, err)
		return
	}
	http.Redirect(w, r, "/exceptions?disabled=1", http.StatusSeeOther)
}
