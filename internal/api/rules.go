package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Đọc và sửa bộ luật qua REST (LLD 09 mục 3.1 và 3.9). Phép kiểm tệp và việc ghi bảng là của gói detect; ở đây chỉ có
// quyền, kiểm toán và hình dạng phản hồi. Trang web sẽ đi cùng một đường này.

// ActionRuleUpdate là tên trong kiểm toán của một lần sửa luật.
const ActionRuleUpdate = "rule.update"

// Rules là bộ luật mà cổng đọc và sửa. Update trả detect.ErrNoRule, *detect.InvalidError, *detect.VersionError,
// pgdb.ErrCommitUnknown hay lỗi của PostgreSQL; người gọi đã kiểm quyền.
type Rules interface {
	List(ctx context.Context) ([]detect.Stored, error)
	// Get trả luật id cùng mọi phiên bản của nó, mới nhất trước.
	Get(ctx context.Context, id string) (detect.Stored, []detect.Revision, error)
	Update(ctx context.Context, by Caller, id string, data []byte) (detect.Change, error)
}

// RulesDB là phần của pool siem_api mà kho luật dùng.
type RulesDB interface {
	pgdb.Beginner
	detect.DB
}

var _ Rules = auditedRules{}

// NewRules trả Rules trên db, đăng nhập bằng siem_api. Dùng đồng thời được khi db dùng đồng thời được.
func NewRules(db RulesDB) Rules { return auditedRules{db: db} }

// auditedRules là Rules trên PostgreSQL, mỗi lần sửa một dòng kiểm toán trong cùng giao dịch.
type auditedRules struct{ db RulesDB }

// List cài Rules.
func (a auditedRules) List(ctx context.Context) ([]detect.Stored, error) {
	return detect.List(ctx, a.db)
}

// Get cài Rules.
func (a auditedRules) Get(ctx context.Context, id string) (detect.Stored, []detect.Revision, error) {
	rule, err := detect.Get(ctx, a.db, id)
	if err != nil {
		return detect.Stored{}, nil, err
	}
	versions, err := detect.Revisions(ctx, a.db, id)
	return rule, versions, err
}

// Update cài Rules. Dòng kiểm toán mang số phiên bản cũ và mới, không mang nội dung luật.
func (a auditedRules) Update(ctx context.Context, by Caller, id string, data []byte) (change detect.Change, err error) {
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		if change, err = detect.Save(ctx, tx, id, data, by.Actor); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionRuleUpdate, Object: id, Result: audit.OK, ClientIP: by.ClientIP,
			RequestID: by.RequestID, Detail: map[string]int32{"from": change.From, "to": change.To},
		}, nil
	})
	if err != nil {
		return detect.Change{}, err
	}
	return change, nil
}

// ruleRoutes là các đường của bộ luật.
func (h *Handler) ruleRoutes() []Route {
	return []Route{
		{Pattern: "GET /v1/rules", Perm: auth.RulesRead, Handler: h.adapt(h.listRules)},
		{Pattern: "GET /v1/rules/{id}", Perm: auth.RulesRead, Handler: h.adapt(h.getRule)},
		// Sửa một luật đang canh còn đòi rules.publish; chế độ của luật chỉ biết được sau khi đọc nó (putRule).
		{Pattern: "PUT /v1/rules/{id}", Perm: auth.RulesDraft, Action: ActionRuleUpdate, Handler: h.named(h.putRule)},
	}
}

// ruleJSON là một luật trong phản hồi. Thêm trường được, đổi hay bỏ trường thì sang /v2.
type ruleJSON struct {
	RuleID    string    `json:"rule_id"`
	Version   int32     `json:"version"`
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Mode      string    `json:"mode"`
	Every     string    `json:"every"`
	Window    string    `json:"window"`
	Entity    []string  `json:"entity"`
	ModeSince time.Time `json:"mode_since"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`
	// Broken nói vì sao bản đang chạy không biên dịch được; vắng khi luật chạy được.
	Broken string `json:"broken,omitempty"`
}

// ruleDetailJSON là thân của GET /v1/rules/{id}.
type ruleDetailJSON struct {
	ruleJSON
	Source   string        `json:"source"`
	Versions []versionJSON `json:"versions"`
}

// versionJSON là một phiên bản đã lưu.
type versionJSON struct {
	Version   int32     `json:"version"`
	Author    string    `json:"author"`
	CreatedAt time.Time `json:"created_at"`
	Source    string    `json:"source"`
}

// ruleChangeJSON là thân của PUT thành công.
type ruleChangeJSON struct {
	RuleID          string `json:"rule_id"`
	Version         int32  `json:"version"`
	PreviousVersion int32  `json:"previous_version"`
}

// fieldProblem là một chỗ sai của tệp luật trong thân problem.
type fieldProblem struct {
	Line    int    `json:"line"`
	Key     string `json:"key"`
	Message string `json:"message"`
}

// describe đổi một dòng của bảng luật thành JSON.
func describe(s detect.Stored) ruleJSON {
	r := s.Rule()
	out := ruleJSON{
		RuleID: s.ID, Version: s.Version, Mode: s.Mode, Name: r.Name, Entity: []string{},
		ModeSince: s.ModeSince.UTC(), UpdatedAt: s.UpdatedAt.UTC(), UpdatedBy: s.Author,
	}
	if r.Broken != nil {
		out.Broken = r.Broken.Error()
		return out
	}
	out.Severity, out.Every, out.Window, out.Entity = r.Severity.String(), r.Every.String(), r.Window.String(), r.EntityNames()
	return out
}

// ruleID đọc mã luật ở đường dẫn. Mã sai dạng là 404 như mã không có.
func (h *Handler) ruleID(r *http.Request) (string, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return "", apiErr
	}
	id := r.PathValue("id")
	if !detect.ValidID(id) {
		return "", noRule()
	}
	return id, nil
}

// noRule là 404 của một luật không có.
func noRule() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such rule"}
}

// listRules là GET /v1/rules.
func (h *Handler) listRules(r *http.Request, _ Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rules, err := h.rules.List(ctx)
	if err != nil {
		return nil, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	out := struct {
		Rules []ruleJSON `json:"rules"`
	}{Rules: make([]ruleJSON, len(rules))}
	for i, s := range rules {
		out.Rules[i] = describe(s)
	}
	return encode(out)
}

// getRule là GET /v1/rules/{id}.
func (h *Handler) getRule(r *http.Request, _ Caller) ([]byte, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	rule, versions, err := h.rules.Get(ctx, id)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	h.storeUp(true)
	out := ruleDetailJSON{ruleJSON: describe(rule), Source: rule.Source, Versions: make([]versionJSON, len(versions))}
	for i, v := range versions {
		out.Versions[i] = versionJSON{Version: v.Version, Author: v.Author, CreatedAt: v.CreatedAt.UTC(), Source: v.Source}
	}
	return encode(out)
}

// putRule là PUT /v1/rules/{id}: thân là YAML của phiên bản kế, cùng khuôn với tệp luật. Lần chạy kế của jobs dùng nó.
//
// Luật đang canh đòi rules.publish. Chế độ đọc trước khi ghi có thể đã đổi lúc ghi, nhưng đổi chế độ cũng là một phiên
// bản mới, nên lần ghi đó ra 409 chứ không lọt qua bằng quyền cũ.
func (h *Handler) putRule(w http.ResponseWriter, r *http.Request, by Caller) {
	body, apiErr := h.updateRule(w, r, by)
	h.reply(w.(*response), r, body, apiErr)
}

// updateRule là thân của putRule.
func (h *Handler) updateRule(w http.ResponseWriter, r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	current, _, err := h.rules.Get(ctx, id)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	if current.Mode != "draft" && !by.Allows(auth.RulesPublish) {
		h.denials.Denied(r.Context(), by.Actor, audit.Entry{
			Actor: by.Actor, Action: ActionRuleUpdate, Object: id, ClientIP: by.ClientIP, RequestID: by.RequestID,
		})
		return nil, &apiError{
			status: http.StatusForbidden, kind: contract.ProblemForbidden, title: "Not allowed",
			detail: "Editing a rule that is watching needs rules.publish",
		}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, detect.MaxFileBytes))
	if err != nil {
		return nil, &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidRule, title: "Invalid rule",
			detail: "The body must be the rule as YAML, at most 64 KiB",
		}
	}
	change, err := h.rules.Update(ctx, by, id, data)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(ruleChangeJSON{RuleID: id, Version: change.To, PreviousVersion: change.From})
}

// ruleError đổi lỗi của kho luật thành phản hồi.
func (h *Handler) ruleError(requestCtx context.Context, err error) *apiError {
	var (
		invalid *detect.InvalidError
		version *detect.VersionError
	)
	switch {
	case errors.As(err, &invalid):
		return &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidRule, title: "Invalid rule",
			detail: invalid.Error(), fields: fieldProblems(invalid.Err),
		}
	case errors.As(err, &version):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not saved", detail: version.Error()}
	case errors.Is(err, detect.ErrNoRule):
		return noRule()
	case errors.Is(err, pgdb.ErrCommitUnknown):
		// Có thể đã ghi. Gửi lại thì nhận 409 nêu bản đang chạy, không ghi hai lần.
		return unavailable(err)
	}
	return h.storeError(requestCtx, err)
}

// fieldProblems gom mọi *detect.FieldError trong err, theo thứ tự chúng được tìm thấy. Phải tự đi cây lỗi: errors.As chỉ
// trả cái đầu, mà người viết luật cần thấy mọi chỗ sai trong một lần gửi.
func fieldProblems(err error) []fieldProblem {
	if joined, ok := err.(interface{ Unwrap() []error }); ok { //nolint:errorlint // cần đúng nút này, không phải nút con đầu
		var out []fieldProblem
		for _, inner := range joined.Unwrap() {
			out = append(out, fieldProblems(inner)...)
		}
		return out
	}
	if field, ok := errors.AsType[*detect.FieldError](err); ok {
		return []fieldProblem{{Line: field.Line, Key: field.Key, Message: field.Err.Error()}}
	}
	return nil
}
