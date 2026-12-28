package api

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/search"
)

// Đọc và sửa bộ luật qua REST (LLD 09 mục 3.1 và 3.9). Phép kiểm tệp và việc ghi bảng là của gói detect; quyền, lời từ
// chối và hình dạng dữ liệu nằm ở RuleDesk (ruledesk.go), chung với trang luật. Ở đây còn đường dẫn, thân yêu cầu và
// dòng kiểm toán của kho luật.

// Tên trong kiểm toán của ba việc trên luật.
const (
	ActionRuleCreate = "rule.create"
	ActionRuleUpdate = "rule.update"
	ActionRuleMode   = "rule.mode"
)

// Rules là kho luật mà RuleDesk đọc và sửa. Các việc ghi trả detect.ErrNoRule, detect.ErrRuleExists, detect.ErrTooManyRules,
// *detect.InvalidError, *detect.VersionError, *detect.ModeError, pgdb.ErrCommitUnknown hay lỗi của PostgreSQL; người gọi
// đã kiểm quyền.
type Rules interface {
	List(ctx context.Context) ([]detect.Stored, error)
	// Get trả luật id cùng mọi phiên bản của nó, mới nhất trước.
	Get(ctx context.Context, id string) (detect.Stored, []detect.Revision, error)
	Update(ctx context.Context, by Caller, id string, data []byte) (detect.Change, error)
	// Create lưu data làm luật mới và trả mã của nó.
	Create(ctx context.Context, by Caller, data []byte) (string, error)
	// SetMode đổi chế độ; expect khác 0 là phiên bản người gọi đang nhìn (xem detect.SetMode).
	SetMode(ctx context.Context, by Caller, id string, to detect.Mode, expect int32) (detect.Switch, error)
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
func (a auditedRules) SetMode(ctx context.Context, by Caller, id string, to detect.Mode, expect int32) (sw detect.Switch, err error) {
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		if sw, err = detect.SetMode(ctx, tx, id, to, expect, by.Actor); err != nil {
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

// listRules là GET /v1/rules.
func (h *Handler) listRules(r *http.Request, _ Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	rules, err := h.desk.List(r.Context())
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		Rules []RuleInfo `json:"rules"`
	}{Rules: rules})
}

// getRule là GET /v1/rules/{id}.
func (h *Handler) getRule(r *http.Request, _ Caller) ([]byte, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	rule, err := h.desk.Get(r.Context(), id)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(rule)
}

// putRule là PUT /v1/rules/{id}: thân là YAML của phiên bản kế, cùng khuôn với tệp luật. Lần chạy kế của jobs dùng nó.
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
	data, apiErr := ruleBody(w, r)
	if apiErr != nil {
		return nil, apiErr
	}
	change, err := h.desk.Update(r.Context(), by, id, data)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(change)
}

// forbid ghi một dòng "bị từ chối" và trả 403: người gọi qua được quyền của đường nhưng việc này đòi thêm điều kiện,
// như xem được mọi nguồn.
func (h *Handler) forbid(ctx context.Context, by Caller, action, id, detail string) *apiError {
	h.denials.Denied(ctx, by.Actor, audit.Entry{
		Actor: by.Actor, Action: action, Object: id, ClientIP: by.ClientIP, RequestID: by.RequestID,
	})
	return notAllowed(detail)
}

// deskError đổi lỗi của RuleDesk thành phản hồi REST, và ghi nhận kho đang không trả lời khi nó nói vậy.
func (h *Handler) deskError(requestCtx context.Context, err error) *apiError {
	refusal, ok := errors.AsType[*Refused](err)
	if !ok {
		return internalError(err)
	}
	// Commit không rõ kết quả không nói kho đang chết: lần đọc kế sẽ cho biết.
	if e := refusal.problem; e.status == http.StatusServiceUnavailable && e.cause != nil && !errors.Is(err, pgdb.ErrCommitUnknown) &&
		requestCtx.Err() == nil {
		h.storeUp(false)
	}
	return refusal.problem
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

// createRule là thân của postRule.
func (h *Handler) createRule(w http.ResponseWriter, r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	data, apiErr := ruleBody(w, r)
	if apiErr != nil {
		return nil, apiErr
	}
	change, err := h.desk.Create(r.Context(), by, data)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(change)
}

// setRuleMode là POST /v1/rules/{id}/mode, thân {"mode": …}. Đổi sang chế độ đang có trả 200 và không thêm phiên bản.
func (h *Handler) setRuleMode(r *http.Request, by Caller) ([]byte, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return nil, apiErr
	}
	var body struct {
		Mode string `json:"mode"`
	}
	if apiErr := decodeObject(r.Body, &body, modeWanted); apiErr != nil {
		return nil, apiErr
	}
	change, err := h.desk.SetMode(r.Context(), by, id, body.Mode, 0)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(change)
}
