package api

import (
	"context"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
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

// listExceptions là GET /v1/exceptions: cái đang bật trước, mới nhất trước.
func (h *Handler) listExceptions(r *http.Request, by Caller) ([]byte, *apiError) {
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	exceptions, err := h.exceptionDesk.List(r.Context(), by)
	if err != nil {
		return nil, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return encode(struct {
		Exceptions []ExceptionInfo `json:"exceptions"`
	}{Exceptions: exceptions})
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
	id, err := h.exceptionDesk.Create(r.Context(), by, ExceptionInput{
		RuleID: body.RuleID, Condition: body.Condition, Reason: body.Reason, ExpiresAt: *body.ExpiresAt,
	})
	if err != nil {
		return nil, h.deskError(r.Context(), err)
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
	if err := h.exceptionDesk.Disable(r.Context(), by, id); err != nil {
		return h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return nil
}
