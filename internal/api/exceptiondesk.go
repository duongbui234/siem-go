package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
)

// Bàn làm việc với ngoại lệ (LLD 09 mục 3.5 và 3.10). REST (exceptions.go) và trang của gói web cùng đi qua đây, như
// RuleDesk. Điều kiện có thể chứa giá trị lấy từ log, nên mọi việc đọc hay ghi đều đòi xem được mọi nguồn.

const (
	// previewDays là số ngày cảnh báo mà bảng xem trước chạy điều kiện lên.
	previewDays = 7
	// previewLimit là số cảnh báo nhiều nhất bảng xem trước đọc; chạm trần thì số nó nói là số tối thiểu.
	previewLimit = 1000
)

// RuleAlerts đọc cảnh báo của một luật mà scope được xem, mới nhất trước. *alert.Store cài nó.
type RuleAlerts interface {
	ByRule(ctx context.Context, scope contract.Scope, ruleID string, since time.Time, limit int) ([]alert.Alert, error)
}

var _ RuleAlerts = (*alert.Store)(nil)

// ExceptionDesk làm các việc trên ngoại lệ. Quyền theo đường (rules.read, exceptions.write) do bảng Route kiểm; ở đây
// còn phạm vi nguồn. Không giữ trạng thái nên dùng đồng thời được khi các phụ thuộc dùng đồng thời được. Mọi lỗi trả về
// là *Refused.
type ExceptionDesk struct {
	exceptions Exceptions
	rules      Rules      // nil: không biết ngoại lệ nào đã hết hợp với luật
	alerts     RuleAlerts // nil: cửa này không xem trước (REST)
	denials    Denials
}

// NewExceptionDesk trả bàn làm việc trên các kho đã cho.
func NewExceptionDesk(exceptions Exceptions, rules Rules, alerts RuleAlerts, denials Denials) *ExceptionDesk {
	return &ExceptionDesk{exceptions: exceptions, rules: rules, alerts: alerts, denials: denials}
}

// ExceptionInfo là một ngoại lệ trong phản hồi và trên trang. rule_id vắng là áp cho mọi luật.
type ExceptionInfo struct {
	ExceptionID uuid.UUID  `json:"exception_id"`
	RuleID      string     `json:"rule_id,omitempty"`
	Condition   string     `json:"condition"`
	Reason      string     `json:"reason"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Active      bool       `json:"active"`
	DisabledAt  *time.Time `json:"disabled_at,omitempty"`
	DisabledBy  string     `json:"disabled_by,omitempty"`
	Hits        int64      `json:"hits"`
	LastHitAt   *time.Time `json:"last_hit_at,omitempty"`
	// Stale: đang bật nhưng điều kiện không còn hợp với bản luật đang chạy, nên không chặn gì.
	Stale bool `json:"stale,omitempty"`
}

// ExceptionInput là thứ người tạo đưa vào. RuleID rỗng là mọi luật.
type ExceptionInput struct {
	RuleID    string
	Condition string
	Reason    string
	ExpiresAt time.Time
}

// NoteKind là loại của một điều người tạo cần biết về điều kiện dựng sẵn: chỗ nào nó chặn NHIỀU hơn đúng cảnh báo này.
type NoteKind string

// Các loại lời nhắc. Field của lời nhắc là trường nó nói về.
const (
	NoteCut    NoteKind = "cut"    // giá trị trên cảnh báo đã bị cắt: điều kiện chỉ so phần đầu
	NoteCase   NoteKind = "case"   // phép "=" không phân biệt hoa thường
	NoteNumber NoteKind = "number" // giá trị chữ trông như số nên được so theo số
	NoteEmpty  NoteKind = "empty"  // giá trị rỗng: chặn mọi lần khớp không rõ trường này
)

// ConditionNote là một lời nhắc đi cùng điều kiện dựng sẵn.
type ConditionNote struct {
	Kind  NoteKind
	Field string
}

// DraftProblem nói vì sao không dựng được điều kiện từ một cảnh báo.
type DraftProblem string

// Các lý do. Không lý do nào được giải quyết bằng cách bỏ bớt một trường: điều kiện khi đó rộng hơn cảnh báo.
const (
	DraftNoEntity    DraftProblem = "no-entity"    // luật không gom theo gì
	DraftRuleBroken  DraftProblem = "rule-broken"  // bản đang lưu không biên dịch được
	DraftRuleChanged DraftProblem = "rule-changed" // luật giờ gom theo trường khác cảnh báo này
	DraftUnreadable  DraftProblem = "unreadable"   // giá trị có byte không đọc được, kho cảnh báo đã thay mất
	DraftInexact     DraftProblem = "inexact"      // giá trị không viết thành điều kiện đúng được
)

// ExceptionDraft là điều kiện dựng sẵn từ một cảnh báo. Problem khác rỗng thì Condition rỗng và người tạo tự viết.
type ExceptionDraft struct {
	RuleID    string
	Condition string
	Notes     []ConditionNote
	Problem   DraftProblem
	Field     string // trường gây Problem, khi có
}

// ExceptionPreview là kết quả chạy một điều kiện trên cảnh báo đã có của luật.
type ExceptionPreview struct {
	Days    int
	Checked int  // số cảnh báo đã xét
	Capped  bool // còn cảnh báo cũ hơn trong khoảng mà không xét
	Blocked []alert.Alert
	// Unseen khác rỗng: điều kiện nhắc trường cảnh báo không giữ nên không xem trước được.
	Unseen []string
}

// needAllSources trả lời từ chối khi by không xem được mọi nguồn, và ghi dòng kiểm toán.
func (d *ExceptionDesk) needAllSources(ctx context.Context, by Caller, action, id string) error {
	if by.Scope.All() {
		return nil
	}
	return (&RuleDesk{denials: d.denials}).forbid(ctx, by, action, id,
		"Exceptions can quote values from logs: reading them needs access to every source")
}

// List trả ngoại lệ đang bật trước, mới nhất trước, rồi những cái đã hết.
func (d *ExceptionDesk) List(ctx context.Context, by Caller) ([]ExceptionInfo, error) {
	if err := d.needAllSources(ctx, by, actionAccessDenied, ""); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	exceptions, err := d.exceptions.List(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	rules := map[string]detect.Rule{}
	if d.rules != nil {
		stored, err := d.rules.List(ctx)
		if err != nil {
			return nil, refused(storeFailure(err))
		}
		for _, s := range stored {
			rules[s.ID] = s.Rule()
		}
	}
	out := make([]ExceptionInfo, len(exceptions))
	now := time.Now()
	for i, e := range exceptions {
		out[i] = ExceptionInfo{
			ExceptionID: e.ID, RuleID: e.RuleID, Condition: e.Condition, Reason: e.Reason, CreatedBy: e.Author,
			CreatedAt: e.CreatedAt.UTC(), ExpiresAt: e.ExpiresAt.UTC(), Active: e.Active(now),
			DisabledAt: e.DisabledAt, DisabledBy: e.DisabledBy, Hits: e.Hits, LastHitAt: e.LastHitAt,
		}
		// Luật hỏng thì không chạy gì, và trang của nó đã nói; không gọi ngoại lệ của nó là hết hợp.
		rule, known := rules[e.RuleID]
		out[i].Stale = out[i].Active && (e.RuleID == "" || known && rule.Broken == nil) && !detect.Usable(rule, e)
	}
	return out, nil
}

// Create lưu một ngoại lệ mới của by và trả mã của nó.
func (d *ExceptionDesk) Create(ctx context.Context, by Caller, in ExceptionInput) (uuid.UUID, error) {
	if err := d.needAllSources(ctx, by, ActionExceptionCreate, in.RuleID); err != nil {
		return uuid.Nil, err
	}
	if in.RuleID != "" && !detect.ValidID(in.RuleID) {
		return uuid.Nil, refused(badParameter("rule_id: no such rule"))
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	id, err := d.exceptions.Create(ctx, by, detect.NewException{
		RuleID: in.RuleID, Condition: in.Condition, Reason: in.Reason, ExpiresAt: in.ExpiresAt,
	})
	if err != nil {
		return uuid.Nil, refused(exceptionProblem(err))
	}
	return id, nil
}

// Disable tắt sớm ngoại lệ id; tắt cái đã tắt không đổi gì.
func (d *ExceptionDesk) Disable(ctx context.Context, by Caller, id uuid.UUID) error {
	if err := d.needAllSources(ctx, by, ActionExceptionDisable, id.String()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := d.exceptions.Disable(ctx, by, id); err != nil {
		return refused(exceptionProblem(err))
	}
	return nil
}

// Draft dựng điều kiện của một ngoại lệ cho đúng thực thể của cảnh báo a, theo bản luật đang lưu (ngoại lệ được kiểm
// với bản đó). Người gọi đã đọc a trong phạm vi của by.
func (d *ExceptionDesk) Draft(ctx context.Context, by Caller, a alert.Alert) (ExceptionDraft, error) {
	out := ExceptionDraft{RuleID: a.RuleID}
	rule, err := d.rule(ctx, by, a.RuleID)
	if err != nil {
		return out, err
	}
	// problem trả bản nháp không có điều kiện, cùng lý do.
	problem := func(p DraftProblem, field string) (ExceptionDraft, error) {
		return ExceptionDraft{RuleID: a.RuleID, Problem: p, Field: field}, nil
	}
	switch {
	case rule.Broken != nil:
		return problem(DraftRuleBroken, "")
	case len(a.Entity) == 0:
		return problem(DraftNoEntity, "")
	}
	kept := rule.EntityNames()
	folded := false
	conds := make([]query.Condition, 0, len(a.Entity))
	for _, e := range a.Entity {
		if !slices.Contains(kept, e.Name) {
			return problem(DraftRuleChanged, e.Name)
		}
		// Byte hỏng đã thành U+FFFD khi lưu cảnh báo, còn lúc chạy giá trị vẫn là byte gốc: phép "=" sẽ không bao giờ khớp.
		if strings.ContainsRune(e.Value, utf8.RuneError) {
			return problem(DraftUnreadable, e.Name)
		}
		c := query.Condition{Field: e.Name, Value: e.Value}
		if a.EntityTruncated && alert.MayBeCut(e.Value) {
			c.Prefix = true
			out.Notes = append(out.Notes, ConditionNote{NoteCut, e.Name})
		}
		switch text := query.KindOf(e.Name) == query.KindString; {
		case e.Value == "":
			out.Notes = append(out.Notes, ConditionNote{NoteEmpty, e.Name})
		case text && strings.ContainsFunc(e.Value, isASCIILetter):
			folded = true
		case text && !c.Prefix && query.ComparesAsNumber(e.Value):
			out.Notes = append(out.Notes, ConditionNote{NoteNumber, e.Name})
		}
		conds = append(conds, c)
	}
	if folded {
		out.Notes = append(out.Notes, ConditionNote{Kind: NoteCase})
	}
	if out.Condition, err = query.RowCondition(rule.Plan, conds); err != nil {
		return problem(DraftInexact, "")
	}
	return out, nil
}

// isASCIILetter báo r là chữ A–Z hay a–z, đúng tập mà phép "=" gập (ADR-0017).
func isASCIILetter(r rune) bool { return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' }

// Preview chạy condition trên các cảnh báo 7 ngày qua của luật ruleID, để người tạo thấy nó sẽ chặn cái nào trước khi
// lưu. Cảnh báo làm từ nhật ký kiểm toán không được đếm khi by không có audit.read. Không ghi gì.
func (d *ExceptionDesk) Preview(ctx context.Context, by Caller, ruleID, condition string) (ExceptionPreview, error) {
	out := ExceptionPreview{Days: previewDays}
	rule, err := d.rule(ctx, by, ruleID)
	if err != nil {
		return out, err
	}
	if d.alerts == nil {
		return out, refused(internalError(errors.New("api: this process previews no exceptions")))
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	alerts, err := d.alerts.ByRule(ctx, by.Scope, ruleID, time.Now().Add(-previewDays*24*time.Hour), previewLimit)
	if err != nil {
		return out, refused(storeFailure(err))
	}
	out.Checked, out.Capped = len(alerts), len(alerts) == previewLimit
	out.Blocked, out.Unseen, err = detect.Blocked(rule, condition, alerts)
	if err != nil {
		return out, refused(exceptionProblem(err))
	}
	return out, nil
}

// rule đọc bản đang lưu của luật id cho người xem được mọi nguồn.
func (d *ExceptionDesk) rule(ctx context.Context, by Caller, id string) (detect.Rule, error) {
	if err := d.needAllSources(ctx, by, actionAccessDenied, id); err != nil {
		return detect.Rule{}, err
	}
	if !detect.ValidID(id) || d.rules == nil {
		return detect.Rule{}, refused(noRule())
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	stored, _, err := d.rules.Get(ctx, id)
	if err != nil {
		return detect.Rule{}, refused(ruleProblem(err))
	}
	return stored.Rule(), nil
}

// noException là 404 của một ngoại lệ không có.
func noException() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such exception"}
}

// exceptionProblem đổi lỗi của kho ngoại lệ thành phản hồi.
func exceptionProblem(err error) *apiError {
	var field *detect.ExceptionError
	switch {
	case errors.As(err, &field):
		return badParameter(field.Error())
	case errors.Is(err, detect.ErrNoRule):
		return badParameter("rule_id: no such rule")
	case errors.Is(err, detect.ErrNoException):
		return noException()
	case errors.Is(err, detect.ErrTooManyExceptions):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The exception was not created", detail: err.Error()}
	case errors.Is(err, pgdb.ErrCommitUnknown):
		return unavailable(err)
	}
	return storeFailure(err)
}
