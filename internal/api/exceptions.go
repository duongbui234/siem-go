package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Ngoại lệ qua REST (LLD 09 mục 3.5 và 3.9). Kiểm điều kiện và ghi bảng là của gói detect; ở đây chỉ có quyền, kiểm
// toán và hình dạng phản hồi. Điều kiện có thể chứa giá trị lấy từ log, nên đọc hay ghi đều đòi xem được mọi nguồn.

// Tên trong kiểm toán của hai việc trên ngoại lệ.
const (
	ActionExceptionCreate  = "exception.create"
	ActionExceptionDisable = "exception.disable"
)

// Exceptions là các ngoại lệ mà cổng đọc và sửa. Người gọi đã kiểm quyền. Lỗi: *detect.ExceptionError,
// detect.ErrNoRule, detect.ErrNoException, detect.ErrTooManyExceptions, pgdb.ErrCommitUnknown hay lỗi của PostgreSQL.
type Exceptions interface {
	List(ctx context.Context) ([]detect.Exception, error)
	// Create lưu một ngoại lệ mới và trả mã của nó.
	Create(ctx context.Context, by Caller, in detect.NewException) (uuid.UUID, error)
	// Disable tắt sớm ngoại lệ id; tắt cái đã tắt không đổi gì và không lỗi.
	Disable(ctx context.Context, by Caller, id uuid.UUID) error
}

var _ Exceptions = auditedExceptions{}

// NewExceptions trả Exceptions trên db, đăng nhập bằng siem_api. Dùng đồng thời được khi db dùng đồng thời được.
func NewExceptions(db RulesDB) Exceptions { return auditedExceptions{db: db} }

// auditedExceptions là Exceptions trên PostgreSQL, mỗi lần đổi một dòng kiểm toán trong cùng giao dịch.
type auditedExceptions struct{ db RulesDB }

// List cài Exceptions.
func (a auditedExceptions) List(ctx context.Context) ([]detect.Exception, error) {
	return detect.ListExceptions(ctx, a.db)
}

// Create cài Exceptions. Dòng kiểm toán mang luật, điều kiện và hạn: nó là chỗ tra lại "ai đã chặn cái gì", kể cả khi
// ai đó sửa bảng ngoại lệ bằng tay. Lý do người viết gõ không vào kiểm toán, như ghi chú đóng cảnh báo.
func (a auditedExceptions) Create(ctx context.Context, by Caller, in detect.NewException) (id uuid.UUID, err error) {
	err = audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		if id, err = detect.CreateException(ctx, tx, in, by.Actor); err != nil {
			return audit.Entry{}, err
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionExceptionCreate, Object: id.String(), Result: audit.OK, ClientIP: by.ClientIP,
			RequestID: by.RequestID, Detail: map[string]any{
				"rule_id": in.RuleID, "condition": in.Condition, "expires_at": in.ExpiresAt.UTC(),
			},
		}, nil
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

// Disable cài Exceptions.
func (a auditedExceptions) Disable(ctx context.Context, by Caller, id uuid.UUID) error {
	return audit.Do(ctx, a.db, func(tx pgx.Tx) (audit.Entry, error) {
		changed, err := detect.DisableException(ctx, tx, id, by.Actor)
		if err != nil {
			return audit.Entry{}, err
		}
		if !changed {
			return audit.Entry{}, audit.ErrNoChange
		}
		return audit.Entry{
			Actor: by.Actor, Action: ActionExceptionDisable, Object: id.String(), Result: audit.OK, ClientIP: by.ClientIP,
			RequestID: by.RequestID,
		}, nil
	})
}

// exceptionRoutes là các đường của ngoại lệ.
func (h *Handler) exceptionRoutes() []Route {
	return []Route{
		// Đọc còn đòi xem mọi nguồn (listExceptions); exceptions.write đã đòi sẵn điều đó ở vai trò.
		{Pattern: "GET /v1/exceptions", Perm: auth.RulesRead, Handler: h.adapt(h.listExceptions)},
		{Pattern: "POST /v1/exceptions", Perm: auth.ExceptionsWrite, Action: ActionExceptionCreate, Handler: h.named(h.postException)},
		{Pattern: "DELETE /v1/exceptions/{id}", Perm: auth.ExceptionsWrite, Action: ActionExceptionDisable, Handler: h.named(h.deleteException)},
	}
}

// exceptionJSON là một ngoại lệ trong phản hồi. rule_id vắng là áp cho mọi luật.
type exceptionJSON struct {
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
}

// listExceptions là GET /v1/exceptions: cái đang bật trước, mới nhất trước.
func (h *Handler) listExceptions(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	if !by.Scope.All() {
		return nil, h.forbid(r.Context(), by, actionAccessDenied, "",
			"Exceptions can quote values from logs: reading them needs access to every source")
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	exceptions, err := h.exceptions.List(ctx)
	if err != nil {
		return nil, h.storeError(r.Context(), err)
	}
	h.storeUp(true)
	out := struct {
		Exceptions []exceptionJSON `json:"exceptions"`
	}{Exceptions: make([]exceptionJSON, len(exceptions))}
	now := time.Now()
	for i, e := range exceptions {
		out.Exceptions[i] = exceptionJSON{
			ExceptionID: e.ID, RuleID: e.RuleID, Condition: e.Condition, Reason: e.Reason, CreatedBy: e.Author,
			CreatedAt: e.CreatedAt.UTC(), ExpiresAt: e.ExpiresAt.UTC(), Active: e.Active(now),
			DisabledAt: e.DisabledAt, DisabledBy: e.DisabledBy, Hits: e.Hits, LastHitAt: e.LastHitAt,
		}
	}
	return encode(out)
}

// postException là POST /v1/exceptions.
func (h *Handler) postException(w http.ResponseWriter, r *http.Request, by Caller) {
	body, apiErr := h.createException(r, by)
	h.respond(w, r, http.StatusCreated, body, apiErr)
}

// createException là thân của postException.
func (h *Handler) createException(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	const want = `The body must be JSON {"rule_id": optional, "condition": …, "reason": …, "expires_at": "2027-01-31T00:00:00Z"}`
	var body struct {
		RuleID    string     `json:"rule_id"`
		Condition string     `json:"condition"`
		Reason    string     `json:"reason"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if apiErr := decodeObject(r.Body, &body, want); apiErr != nil {
		return nil, apiErr
	}
	if body.ExpiresAt == nil || body.RuleID != "" && !detect.ValidID(body.RuleID) {
		return nil, badParameter(want)
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	id, err := h.exceptions.Create(ctx, by, detect.NewException{
		RuleID: body.RuleID, Condition: body.Condition, Reason: body.Reason, ExpiresAt: *body.ExpiresAt,
	})
	if err != nil {
		return nil, h.exceptionError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		ExceptionID uuid.UUID `json:"exception_id"`
	}{id})
}

// deleteException là DELETE /v1/exceptions/{id}: tắt sớm, không xoá dòng. 204 cả khi nó đã tắt, nên gửi lại vô hại.
func (h *Handler) deleteException(w http.ResponseWriter, r *http.Request, by Caller) {
	apiErr := h.checkReady()
	if apiErr == nil {
		apiErr = h.disableException(r, by)
	}
	h.respond(w, r, http.StatusNoContent, nil, apiErr)
}

// disableException là thân của deleteException.
func (h *Handler) disableException(r *http.Request, by Caller) *apiError {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || len(r.PathValue("id")) != 36 {
		return noException()
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	if err := h.exceptions.Disable(ctx, by, id); err != nil {
		return h.exceptionError(r.Context(), err)
	}
	h.storeUp(true)
	return nil
}

// noException là 404 của một ngoại lệ không có.
func noException() *apiError {
	return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such exception"}
}

// exceptionError đổi lỗi của kho ngoại lệ thành phản hồi.
func (h *Handler) exceptionError(requestCtx context.Context, err error) *apiError {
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
	return h.storeError(requestCtx, err)
}
