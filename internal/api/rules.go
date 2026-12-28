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
	"github.com/duongbui234/siem-go/internal/search"
)

// Đọc và sửa bộ luật qua REST (LLD 09 mục 3.1 và 3.9). Phép kiểm tệp và việc ghi bảng là của gói detect; ở đây chỉ có
// quyền, kiểm toán và hình dạng phản hồi. Trang web sẽ đi cùng một đường này.

// Tên trong kiểm toán của ba việc trên luật.
const (
	ActionRuleCreate = "rule.create"
	ActionRuleUpdate = "rule.update"
	ActionRuleMode   = "rule.mode"
)

// Rules là bộ luật mà cổng đọc và sửa. Các việc ghi trả detect.ErrNoRule, detect.ErrRuleExists, detect.ErrTooManyRules,
// *detect.InvalidError, *detect.VersionError, *detect.ModeError, pgdb.ErrCommitUnknown hay lỗi của PostgreSQL; người gọi
// đã kiểm quyền.
type Rules interface {
	List(ctx context.Context) ([]detect.Stored, error)
	// Get trả luật id cùng mọi phiên bản của nó, mới nhất trước.
	Get(ctx context.Context, id string) (detect.Stored, []detect.Revision, error)
	Update(ctx context.Context, by Caller, id string, data []byte) (detect.Change, error)
	// Create lưu data làm luật mới và trả mã của nó.
	Create(ctx context.Context, by Caller, data []byte) (string, error)
	SetMode(ctx context.Context, by Caller, id string, to detect.Mode) (detect.Switch, error)
	// Health trả sức khoẻ của mọi luật theo mã (LLD 09 mục 3.8).
	Health(ctx context.Context) (map[string]detect.Health, error)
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

// Health cài Rules.
func (a auditedRules) Health(ctx context.Context) (map[string]detect.Health, error) {
	return detect.ReadHealth(ctx, a.db)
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

// Create cài Rules. Dòng kiểm toán mang mã, số bản và chế độ, không mang nội dung luật.
func (a auditedRules) Create(ctx context.Context, by Caller, data []byte) (id string, err error) {
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		var mode detect.Mode
		if id, mode, err = detect.Create(ctx, tx, data, by.Actor); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionRuleCreate, Object: id, Result: audit.OK, ClientIP: by.ClientIP,
			RequestID: by.RequestID, Detail: map[string]any{"to": 1, "mode_to": mode},
		}, nil
	})
	if err != nil {
		return "", err
	}
	return id, nil
}

// SetMode cài Rules. Đổi sang chế độ đang có không ghi gì, kể cả kiểm toán: không có gì đổi.
func (a auditedRules) SetMode(ctx context.Context, by Caller, id string, to detect.Mode) (sw detect.Switch, err error) {
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		if sw, err = detect.SetMode(ctx, tx, id, to, by.Actor); err != nil {
			return audit.Entry{}, err
		}
		if sw.From == to {
			return audit.Entry{}, audit.ErrNoChange
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionRuleMode, Object: id, Result: audit.OK, ClientIP: by.ClientIP,
			RequestID: by.RequestID, Detail: map[string]any{"from": sw.Change.From, "to": sw.Change.To, "mode_from": sw.From, "mode_to": to},
		}, nil
	})
	if err != nil {
		return detect.Switch{}, err
	}
	return sw, nil
}

// ruleRoutes là các đường của bộ luật.
func (h *Handler) ruleRoutes() []Route {
	routes := []Route{
		{Pattern: "GET /v1/rules", Perm: auth.RulesRead, Handler: h.adapt(h.listRules)},
		{Pattern: "GET /v1/rules/{id}", Perm: auth.RulesRead, Handler: h.adapt(h.getRule)},
		// Sửa một luật đang canh còn đòi rules.publish; chế độ của luật chỉ biết được sau khi đọc nó (putRule).
		{Pattern: "PUT /v1/rules/{id}", Perm: auth.RulesDraft, Action: ActionRuleUpdate, Handler: h.named(h.putRule)},
		// Tạo luật ở chế độ "chỉ ghi nhận" còn đòi rules.publish; chế độ nằm trong thân (createRule).
		{Pattern: "POST /v1/rules", Perm: auth.RulesDraft, Action: ActionRuleCreate, Handler: h.named(h.postRule)},
		{Pattern: "POST /v1/rules/{id}/mode", Perm: auth.RulesPublish, Action: ActionRuleMode, Handler: h.adapt(h.setRuleMode)},
	}
	if h.searches != nil {
		// Thử luật đặt một câu tìm, nên còn đòi events.search (testRule).
		routes = append(routes, Route{Pattern: "POST /v1/rules/{id}/test", Perm: auth.RulesDraft, Action: search.Action, Handler: h.named(h.testRule)})
	}
	return routes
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
	// Health nói luật có đang canh được không; vắng khi luật vừa được thêm giữa hai lần đọc.
	Health *healthJSON `json:"health,omitempty"`
}

// healthJSON là sức khoẻ của một luật (LLD 09 mục 3.8).
type healthJSON struct {
	State     detect.HealthState `json:"state"`
	LastRun   time.Time          `json:"last_run_at,omitzero"`
	LastOK    time.Time          `json:"last_ok_at,omitzero"`
	LastMatch time.Time          `json:"last_match_at,omitzero"`
	// Error là loại lỗi trong danh sách đóng của detect, không bao giờ thông điệp.
	Error      string    `json:"error,omitempty"`
	ErrorSince time.Time `json:"error_since,omitzero"`
	DisabledAt time.Time `json:"disabled_at,omitzero"`
	PartialAt  time.Time `json:"partial_at,omitzero"`
	Matches    int64     `json:"matches"`
	// EmptyEntity vắng khi chưa có tín hiệu nào: tỉ lệ luôn đi cùng cỡ mẫu của nó.
	EmptyEntity *ratioJSON `json:"empty_entity,omitempty"`
	Gaps        []gapJSON  `json:"gaps"`
}

// ratioJSON là một tỉ lệ cùng số mẫu nó được tính trên.
type ratioJSON struct {
	Ratio  float64 `json:"ratio"`
	Sample int64   `json:"sample"`
}

// gapJSON là một quãng luật đã không xét. From, To là giờ sự kiện, trừ khi lý do là catch_up_limit (giờ kho nhận).
type gapJSON struct {
	Kind   string    `json:"kind"` // paused, broken, late hay cut
	Reason string    `json:"reason,omitempty"`
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
}

// describeHealth đổi sức khoẻ thành JSON.
func describeHealth(h detect.Health) *healthJSON {
	out := &healthJSON{
		State: h.State, LastRun: h.LastRun.UTC(), LastOK: h.LastOK.UTC(), LastMatch: h.LastMatch.UTC(), Error: h.Error,
		ErrorSince: h.ErrorSince.UTC(), DisabledAt: h.DisabledAt.UTC(), PartialAt: h.PartialAt.UTC(), Matches: h.Matches,
		Gaps: make([]gapJSON, len(h.Gaps)),
	}
	if h.Matches > 0 {
		out.EmptyEntity = &ratioJSON{Ratio: float64(h.EmptyEntities) / float64(h.Matches), Sample: h.Matches}
	}
	for i, g := range h.Gaps {
		out.Gaps[i] = gapJSON{Kind: g.Cause, Reason: g.Reason, From: g.From.UTC(), To: g.To.UTC()}
	}
	return out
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

// ruleChangeJSON là thân của một lần ghi luật thành công. Luật mới tạo không có bản trước nên vắng previous_version.
type ruleChangeJSON struct {
	RuleID          string `json:"rule_id"`
	Version         int32  `json:"version"`
	PreviousVersion int32  `json:"previous_version,omitempty"`
	// Warnings là điều người lưu cần biết dù luật đúng; vắng khi không có gì.
	Warnings []string `json:"warnings,omitempty"`
}

// warnAbsence là lời nhắc của luật "ít hơn N" (LLD 09 mục 3.3): "stats by" không có dòng nào cho thứ không gửi gì.
const warnAbsence = "This rule waits for each window to close and only counts what sent at least one matching event in it: " +
	"a machine or user that sends nothing is not noticed."

// ruleWarnings trả lời nhắc cho tệp luật data đã được lưu. Tệp không đọc được thì không nhắc gì: lần lưu đã qua nên
// không xảy ra.
func ruleWarnings(data []byte) []string {
	if rule, err := detect.Parse("rule.yaml", data); err == nil && rule.WaitsForClose() {
		return []string{warnAbsence}
	}
	return nil
}

// fieldProblem là một chỗ sai của tệp luật trong thân problem.
type fieldProblem struct {
	Line    int    `json:"line"`
	Key     string `json:"key"`
	Message string `json:"message"`
}

// describe đổi một dòng của bảng luật thành JSON, kèm sức khoẻ của nó nếu health có.
func describe(s detect.Stored, health map[string]detect.Health) ruleJSON {
	r := s.Rule()
	out := ruleJSON{
		RuleID: s.ID, Version: s.Version, Mode: s.Mode, Name: r.Name, Entity: []string{},
		ModeSince: s.ModeSince.UTC(), UpdatedAt: s.UpdatedAt.UTC(), UpdatedBy: s.Author,
	}
	if h, ok := health[s.ID]; ok {
		out.Health = describeHealth(h)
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
	health, err := h.rules.Health(ctx)
	if err != nil {
		return nil, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	out := struct {
		Rules []ruleJSON `json:"rules"`
	}{Rules: make([]ruleJSON, len(rules))}
	for i, s := range rules {
		out.Rules[i] = describe(s, health)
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
	health, err := h.rules.Health(ctx)
	if err != nil {
		return nil, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	out := ruleDetailJSON{ruleJSON: describe(rule, health), Source: rule.Source, Versions: make([]versionJSON, len(versions))}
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
	if current.Mode != string(detect.ModeDraft) && !by.Allows(auth.RulesPublish) {
		return nil, h.forbid(r.Context(), by, ActionRuleUpdate, id, "Editing a rule that is not a draft needs rules.publish")
	}
	data, apiErr := ruleBody(w, r)
	if apiErr != nil {
		return nil, apiErr
	}
	change, err := h.rules.Update(ctx, by, id, data)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(ruleChangeJSON{RuleID: id, Version: change.To, PreviousVersion: change.From, Warnings: ruleWarnings(data)})
}

// forbid ghi một dòng "bị từ chối" và trả 403: người gọi qua được quyền của đường nhưng việc này đòi thêm điều kiện,
// như rules.publish (chỉ biết sau khi đọc luật hay đọc thân) hay xem được mọi nguồn.
func (h *Handler) forbid(ctx context.Context, by Caller, action, id, detail string) *apiError {
	h.denials.Denied(ctx, by.Actor, audit.Entry{
		Actor: by.Actor, Action: action, Object: id, ClientIP: by.ClientIP, RequestID: by.RequestID,
	})
	return &apiError{status: http.StatusForbidden, kind: contract.ProblemForbidden, title: "Not allowed", detail: detail}
}

// ruleBody đọc thân là YAML của một luật, không quá trần của tệp luật.
func ruleBody(w http.ResponseWriter, r *http.Request) ([]byte, *apiError) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, detect.MaxFileBytes))
	if err != nil {
		return nil, &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidRule, title: "Invalid rule",
			detail: "The body must be the rule as YAML, at most 64 KiB",
		}
	}
	return data, nil
}

// postRule là POST /v1/rules: thân là YAML của luật mới, version 1, mode draft hay record.
func (h *Handler) postRule(w http.ResponseWriter, r *http.Request, by Caller) {
	body, apiErr := h.createRule(w, r, by)
	h.respond(w, r, http.StatusCreated, body, apiErr)
}

// createRule là thân của postRule. Đọc luật một lần ở đây để biết chế độ trước khi ghi: detect.Create đọc lại và kiểm
// đủ, nên tệp sai thì để nó nói chỗ sai.
func (h *Handler) createRule(w http.ResponseWriter, r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	data, apiErr := ruleBody(w, r)
	if apiErr != nil {
		return nil, apiErr
	}
	if rule, err := detect.Parse("rule.yaml", data); err == nil && rule.Mode != detect.ModeDraft && !by.Allows(auth.RulesPublish) {
		return nil, h.forbid(r.Context(), by, ActionRuleCreate, rule.ID, "A rule that starts by recording needs rules.publish")
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id, err := h.rules.Create(ctx, by, data)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(ruleChangeJSON{RuleID: id, Version: 1, Warnings: ruleWarnings(data)})
}

// ruleModeJSON là thân của POST /v1/rules/{id}/mode thành công.
type ruleModeJSON struct {
	ruleChangeJSON
	Mode         detect.Mode `json:"mode"`
	PreviousMode detect.Mode `json:"previous_mode"`
}

// setRuleMode là POST /v1/rules/{id}/mode, thân {"mode": …}. Đổi sang chế độ đang có trả 200 và không thêm phiên bản.
func (h *Handler) setRuleMode(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	const want = `The body must be JSON {"mode":"draft"|"record"|"alert"|"paused"}`
	var body struct {
		Mode string `json:"mode"`
	}
	if apiErr := decodeObject(r.Body, &body, want); apiErr != nil {
		return nil, apiErr
	}
	to, ok := detect.ParseMode(body.Mode)
	if !ok {
		return nil, badParameter(want)
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	sw, err := h.rules.SetMode(ctx, by, id, to)
	if err != nil {
		return nil, h.ruleError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(ruleModeJSON{
		RuleID: id, Version: sw.Change.To, PreviousVersion: sw.Change.From,
		Mode: to, PreviousMode: sw.From,
	})
}

// ruleError đổi lỗi của kho luật thành phản hồi.
func (h *Handler) ruleError(requestCtx context.Context, err error) *apiError {
	var (
		invalid *detect.InvalidError
		version *detect.VersionError
		mode    *detect.ModeError
	)
	switch {
	case errors.As(err, &invalid):
		return &apiError{
			status: http.StatusBadRequest, kind: contract.ProblemInvalidRule, title: "Invalid rule",
			detail: invalid.Error(), fields: fieldProblems(invalid.Err),
		}
	case errors.As(err, &version):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not saved", detail: version.Error()}
	case errors.As(err, &mode):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The mode was not changed", detail: mode.Error()}
	case errors.Is(err, detect.ErrRuleExists), errors.Is(err, detect.ErrTooManyRules):
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "The rule was not created", detail: err.Error()}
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
