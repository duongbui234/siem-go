package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Trang một cảnh báo (LLD 07 mục 3.7): vì sao nó kêu, nút nhận và form đóng. Gửi form đúng thì máy chủ chuyển hướng
// về trang (POST rồi chuyển hướng), nên bấm tải lại không gửi lại. Đổi trạng thái đi qua api.Triage, cùng hàm với REST.

// copyLayout là dạng RFC 3339 cho hai mốc để chép, với độ lệch luôn viết bằng số (UTC là "+00:00", không phải "Z").
const copyLayout = "2006-01-02T15:04:05-07:00"

// maxCloseForm là trần thân form đóng. Ghi chú tối đa api.MaxNote byte, mà trình duyệt mã hoá một byte ngoài ASCII
// thành ba ký tự "%XX": trần 8 KiB của các form khác sẽ từ chối một ghi chú tiếng Việt đúng cỡ.
const maxCloseForm = 3*api.MaxNote + 1<<10

// triageFailed là tiêu đề trang lỗi khi một form nhận hay đóng không đọc được.
const triageFailed = "Không làm được"

// alertIDRe là dạng của mã cảnh báo. Đường dẫn sai dạng không tới kho.
var alertIDRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// verdictName là một kết luận cùng tên hiện cho người dùng.
type verdictName struct {
	Value alert.Verdict
	Name  string
}

// verdictNames là ba kết luận theo thứ tự hiện.
var verdictNames = []verdictName{
	{alert.TruePositive, "Đúng là tấn công"},
	{alert.FalsePositive, "Báo nhầm"},
	{alert.Benign, "Việc thật nhưng vô hại"},
}

// closeProblems đổi lý do từ chối của api.CheckClose thành câu cho người dùng.
var closeProblems = map[error]string{
	api.ErrVerdict:     "Chọn một kết luận.",
	api.ErrNoteTooLong: fmt.Sprintf("Ghi chú dài quá: tối đa %d byte.", api.MaxNote),
	api.ErrNoteNUL:     "Ghi chú có ký tự NUL, không lưu được.",
}

// detailData là dữ liệu của trang một cảnh báo. Mọi chữ đến từ cảnh báo đều có thể do người gửi log đặt.
type detailData struct {
	ID, List                 string // mã, và đường về danh sách cùng trạng thái
	Notice                   string // form đóng sai ở đâu
	Conflict                 bool   // thao tác vừa rồi thua vì cảnh báo đã đóng
	LostNote                 string // ghi chú đã gõ cho thao tác đó
	Status, Severity, Reason string
	Rule, Sources, Count     string
	Author, Reference        string // tác giả và bản gốc của luật; rỗng khi luật không ghi
	Weak, WeakUnknown        string // nguồn nhận danh tính yếu; WeakUnknown khác rỗng là không hỏi được
	Version                  int32
	Entity                   []entityRef
	Truncated                bool
	Incomplete               bool // số sự kiện có thể thiếu vì luật chạm trần tín hiệu (ADR-0055)
	Late                     bool // phát hiện muộn: dò lùi tìm ra trên log đã lưu (ADR-0062)
	First, Last, Created     string
	Acknowledged             string // rỗng khi chưa nhận
	Closed, Verdict, Note    string // Closed rỗng khi chưa đóng
	ClosedBy                 string // rỗng khi kiểm toán không biết
	Query, From, To          string // để chép sang chỗ tra cứu; không dựng sẵn lệnh nào
	CanAck, CanClose         bool
	SeenSources              []string      // đi theo form đóng: cảnh báo thêm nguồn sau lúc này thì không đóng (ADR-0047)
	Verdicts                 []verdictName // cho form đóng
	FormVerdict              alert.Verdict
	FormNote                 string   // chữ đã gõ, khi form bị từ chối
	CanSearch                bool     // hiện nút "Xem sự kiện"
	CanExcept                bool     // hiện liên kết tạo ngoại lệ
	EventNotes               []string // vì sao câu của nút đó ra nhiều hơn cảnh báo, hay vì sao không có nút
	Guide                    ruleGuide
}

// ruleGuide là lời dặn của luật cho người đang xem một cảnh báo. Giá trị zero là không có gì để hiện.
type ruleGuide struct {
	IgnoreWhen, SuspiciousWhen string
	Version                    int32  // phiên bản hai câu được đọc ra, khi nó khác phiên bản đã dựng cảnh báo; 0 là trùng
	Unknown                    string // vì sao không đọc được luật
}

// lateSearch là câu đi cùng nút "Xem sự kiện" của một cảnh báo phát hiện muộn.
const lateSearch = "Câu tìm dùng danh sách hiện tại, không phải bản lúc dò: mục đã rời danh sách thì sự kiện của nó không còn hiện."

// guideNotRead là câu hiện khi không đọc được luật để lấy lời dặn.
const guideNotRead = "Không đọc được luật để hiện lời dặn."

// attempt là một thao tác vừa gửi mà không được ghi: những gì trang cần để nói lại với người gõ.
type attempt struct {
	notice   string // form sai ở đâu
	conflict bool   // người khác đã đóng trước
	verdict  alert.Verdict
	note     string // giữ lại trong form khi form còn đó
	lostNote string // hiện thành chữ khi không còn form nào
}

// alertPage là GET /alerts/{id}.
func (s *Site) alertPage(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.showAlert(w, r, who, http.StatusOK, attempt{})
}

// showAlert đọc cảnh báo trong phạm vi của who và dựng trang của nó với mã status. tried khác zero khi trang trả lời
// cho một thao tác không được ghi. Mã sai dạng, không có hay ngoài phạm vi là cùng một trang 404.
func (s *Site) showAlert(w http.ResponseWriter, r *http.Request, who auth.Principal, status int, tried attempt) {
	id := r.PathValue("id")
	if !alertIDRe.MatchString(id) {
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
	// Chỉ hỏi kiểm toán khi đã đóng: câu đó đọc cả bảng.
	closedBy := ""
	if a.Status == alert.StatusClosed {
		if closedBy, err = s.history.ActorOf(ctx, api.ActionAlertClose, a.ID); err != nil {
			s.failed(w, r, err)
			return
		}
	}
	note := newTyped(tried.note) // chỉ ô chữ để sửa rồi gửi lại; ghi chú chỉ để xem (lostNote) vẫn qua bộ lọc
	tried.note = note.slot
	data := detail(a, closedBy, who, tried)
	data.Guide = s.guide(ctx, who, a)
	// Hỏi nguồn nào nhận danh tính yếu theo cấu hình hiện tại. Không hỏi được thì trang vẫn mở, và nói ra.
	if weak, err := s.sources.Weak(ctx, actor(w, r, who), a.SourceIDs); err != nil {
		data.WeakUnknown = weakNotKnown
	} else {
		data.Weak = strings.Join(weak, ", ")
	}
	s.render(w, r, status, s.pages.alert, view{Title: a.RuleName, Who: who, Data: data}, note)
}

// guide đọc lời dặn "bỏ qua khi" và "đáng ngờ khi" của luật đã dựng cảnh báo a, cho showAlert.
//
// Đọc bản luật đang lưu chứ không đọc bản đã dựng cảnh báo: người viết sửa lời dặn là để mọi cảnh báo đang mở cũng được
// hưởng. Hai phiên bản khác nhau thì Version nói ra, vì ngưỡng hay điều kiện có thể đã đổi. Người không có quyền xem luật
// (vai trò chỉ xem) không được gì. Lời dặn chỉ để giúp đọc, nên lỗi đọc không làm hỏng trang cảnh báo; nó thành một câu
// trong Unknown.
func (s *Site) guide(ctx context.Context, who auth.Principal, a alert.Alert) ruleGuide {
	if !who.Allows(auth.RulesRead) {
		return ruleGuide{}
	}
	rule, err := s.rules.Get(ctx, a.RuleID)
	if err != nil {
		if r := refusal(err); r != nil && r.Status() == http.StatusNotFound {
			return ruleGuide{}
		}
		return ruleGuide{Unknown: guideNotRead}
	}
	g := ruleGuide{IgnoreWhen: rule.IgnoreWhen, SuspiciousWhen: rule.SuspiciousWhen}
	if rule.Version != a.RuleVersion && (g.IgnoreWhen != "" || g.SuspiciousWhen != "") {
		g.Version = rule.Version
	}
	return g
}

// detail đổi một cảnh báo thành dữ liệu của trang, với những nút mà vai trò của who và trạng thái cho phép. Mọi giờ
// theo múi của bản cài (ADR-0048), kể cả hai mốc để chép: chúng vẫn là RFC 3339 nên `siemctl query -from` nhận được.
func detail(a alert.Alert, closedBy string, who auth.Principal, tried attempt) detailData {
	zone := localtime.Zone(who.TimeZone)
	at := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return localtime.Format(t, zone)
	}
	triage := who.Allows(auth.AlertsTriage) && a.Status != alert.StatusClosed
	from, to := covered(a)
	d := detailData{
		ID: a.ID, List: "/alerts?status=" + string(a.Status),
		Notice: tried.notice, Conflict: tried.conflict, LostNote: tried.lostNote, FormVerdict: tried.verdict, FormNote: tried.note,
		Severity: severityLabel(a.Severity), Reason: a.ReasonIn(zone),
		Rule: a.RuleName, Version: a.RuleVersion, Sources: strings.Join(a.SourceIDs, ", "),
		Author: a.RuleAuthor, Reference: a.RuleReference,
		Count: strconv.FormatInt(a.EventCount, 10), Entity: entityRefs(a, who.Allows(auth.EventsSearch)), Truncated: a.EntityTruncated, Incomplete: a.CountIncomplete, Late: a.RunKind == alert.RunBackmatch,
		First: at(a.FirstEventTime), Last: at(a.LastEventTime), Created: at(a.CreatedAt),
		Acknowledged: at(a.AcknowledgedAt), Closed: at(a.ClosedAt), Note: a.Note, ClosedBy: closedBy,
		Query: a.RuleQuery,
		From:  from.In(zone).Format(copyLayout), To: to.In(zone).Format(copyLayout),
		CanAck: triage && a.Status == alert.StatusNew, CanClose: triage, Verdicts: verdictNames, SeenSources: a.SourceIDs,
		CanExcept: who.Allows(auth.ExceptionsWrite),
	}
	if who.Allows(auth.EventsSearch) {
		if _, notes, err := eventsQuery(a, zone); err != nil {
			d.EventNotes = []string{noQuery}
		} else {
			d.CanSearch, d.EventNotes = true, notes
			// Câu tìm bind danh sách lúc bấm, còn cảnh báo được dựng theo bản lúc dò: mục đã rời danh sách thì câu không
			// còn ra sự kiện nữa. Nói trước để người trực không tưởng log đã mất.
			if d.Late {
				d.EventNotes = append(d.EventNotes, lateSearch)
			}
		}
	}
	for _, t := range tabNames {
		if t.status == a.Status {
			d.Status = t.name
		}
	}
	for _, v := range verdictNames {
		if v.Value == a.Verdict {
			d.Verdict = v.Name
		}
	}
	return d
}

// noAlert trả trang 404 của một cảnh báo.
func (s *Site) noAlert(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	s.render(w, r, http.StatusNotFound, s.pages.message,
		view{Title: "Không có", Who: who, Data: "Không có cảnh báo này."})
}

// actor gói người đang đổi dữ liệu cho kiểm toán, như REST làm.
func actor(w http.ResponseWriter, r *http.Request, who auth.Principal) api.Caller {
	from := origin(w, r)
	return api.Caller{Principal: who, ClientIP: from.ClientIP, RequestID: from.RequestID}
}

// alertAck là POST /alerts/{id}/ack.
func (s *Site) alertAck(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id := r.PathValue("id")
	if !alertIDRe.MatchString(id) {
		s.noAlert(w, r, who)
		return
	}
	if !s.readForm(w, r, maxForm, triageFailed) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	_, err := s.triage.Acknowledge(ctx, actor(w, r, who), id)
	s.afterTriage(w, r, who, id, attempt{}, err)
}

// alertClose là POST /alerts/{id}/close.
func (s *Site) alertClose(w http.ResponseWriter, r *http.Request, who auth.Principal) {
	id := r.PathValue("id")
	if !alertIDRe.MatchString(id) {
		s.noAlert(w, r, who)
		return
	}
	if !s.readForm(w, r, maxCloseForm, triageFailed) {
		return
	}
	verdict := alert.Verdict(r.PostForm.Get("verdict"))
	// Trình duyệt gửi mỗi chỗ xuống dòng của ô chữ thành CRLF; byte hỏng thành U+FFFD như JSON của REST vẫn làm.
	note := strings.ToValidUTF8(strings.ReplaceAll(r.PostForm.Get("note"), "\r\n", "\n"), "\uFFFD")
	if err := api.CheckClose(verdict, note); err != nil {
		s.showAlert(w, r, who, http.StatusBadRequest, attempt{notice: closeProblems[err], verdict: verdict, note: note})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	_, err := s.triage.CloseAlert(ctx, actor(w, r, who), id, verdict, note, r.PostForm["sources"])
	s.afterTriage(w, r, who, id, attempt{verdict: verdict, note: note}, err)
}

// afterTriage trả lời sau khi nhận hay đóng; sent là những gì form đóng vừa gửi. Được thì chuyển hướng về trang cảnh
// báo. Người khác đã đóng trước thì hiện trang đó kèm câu nói ai và là gì, giữ lại ghi chú để người gõ chép được. Cảnh
// báo vừa thêm nguồn thì hiện bản mới, giữ form đã điền: đọc xong bấm lại là đóng đúng thứ vừa đọc.
func (s *Site) afterTriage(w http.ResponseWriter, r *http.Request, who auth.Principal, id string, sent attempt, err error) {
	switch {
	case err == nil:
		http.Redirect(w, r, "/alerts/"+id, http.StatusSeeOther) //nolint:gosec // G710: id đã khớp alertIDRe
	case errors.Is(err, alert.ErrNotFound):
		s.noAlert(w, r, who)
	case errors.Is(err, alert.ErrClosed):
		s.showAlert(w, r, who, http.StatusConflict, attempt{conflict: true, lostNote: sent.note})
	case errors.Is(err, alert.ErrNewSources):
		sent.notice = "Cảnh báo vừa thêm nguồn, xem lại rồi đóng."
		s.showAlert(w, r, who, http.StatusConflict, sent)
	default:
		s.failed(w, r, err)
	}
}
