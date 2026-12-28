package api

import (
	"context"
	"errors"
	"net/netip"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Đổi trạng thái cảnh báo cùng dòng kiểm toán (LLD 07 mục 3.6). REST và trang web đi cùng một đường này.

// MaxNote là trần ghi chú khi đóng, tính bằng byte (LLD 04 mục 5).
const MaxNote = 4 << 10

// Ba lý do một lần đóng bị từ chối trước khi tới kho. Chữ của chúng là chi tiết của lời từ chối trong REST; trang web
// dịch chúng sang tiếng Việt.
var (
	ErrVerdict     = errors.New("verdict must be true_positive, false_positive or benign")
	ErrNoteTooLong = errors.New("note is at most 4096 bytes")
	ErrNoteNUL     = errors.New("note must not contain a NUL character")
)

// CheckClose kiểm kết luận và ghi chú của một lần đóng, cùng một phép cho REST và trang web. NUL bị từ chối vì
// PostgreSQL không giữ được nó trong cột text. Lỗi trả về là một trong ba biến ở trên, trả thẳng không bọc, nên
// trang web tra câu tiếng Việt bằng một map.
func CheckClose(v alert.Verdict, note string) error {
	switch {
	case !v.Valid():
		return ErrVerdict
	case len(note) > MaxNote:
		return ErrNoteTooLong
	case strings.ContainsRune(note, 0):
		return ErrNoteNUL
	}
	return nil
}

// Tên thao tác trong kiểm toán.
const (
	ActionAlertAck   = "alert.ack"
	ActionAlertClose = "alert.close"
)

// Caller là người đang đổi dữ liệu bằng một yêu cầu, đủ để kiểm toán ghi lại.
type Caller struct {
	auth.Principal
	ClientIP  netip.Addr // zero khi không đọc được địa chỉ
	RequestID string
}

// Triage nhận và đóng cảnh báo thay cho by, trong phạm vi nguồn của họ. Người gọi đã kiểm quyền. Mỗi thay đổi thật
// ghi đúng một dòng kiểm toán trong cùng giao dịch; làm lại không đổi gì thì không có dòng. seen của CloseAlert là các
// nguồn người đóng đã thấy, nil khi họ không nói (ADR-0047). Lỗi: alert.ErrNotFound (cả khi ngoài phạm vi),
// alert.ErrClosed, alert.ErrNewSources, pgdb.ErrCommitUnknown, hay lỗi của PostgreSQL.
type Triage interface {
	Acknowledge(ctx context.Context, by Caller, id string) (alert.Alert, error)
	CloseAlert(ctx context.Context, by Caller, id string, v alert.Verdict, note string, seen []string) (alert.Alert, error)
}

var _ Triage = auditedTriage{}

// NewTriage trả Triage ghi qua db. Dùng đồng thời được khi db dùng đồng thời được.
func NewTriage(db pgdb.Beginner) Triage { return auditedTriage{db: db} }

// auditedTriage là Triage trên PostgreSQL.
type auditedTriage struct{ db pgdb.Beginner }

// Acknowledge cài Triage.
func (t auditedTriage) Acknowledge(ctx context.Context, by Caller, id string) (a alert.Alert, err error) {
	err = t.change(ctx, by, ActionAlertAck, id, nil, func(s *alert.Store) (changed bool, err error) {
		a, changed, err = s.Acknowledge(ctx, by.Scope, id, by.Actor)
		return changed, err
	})
	return a, err
}

// CloseAlert cài Triage. Kiểm toán ghi kết luận, không ghi ghi chú: ghi chú là chữ tự do, có thể mang thứ không
// được nằm trong một bảng không ai xoá được, và nó đã ở trên cảnh báo.
func (t auditedTriage) CloseAlert(ctx context.Context, by Caller, id string, v alert.Verdict, note string, seen []string) (a alert.Alert, err error) {
	detail := map[string]alert.Verdict{"verdict": v}
	err = t.change(ctx, by, ActionAlertClose, id, detail, func(s *alert.Store) (changed bool, err error) {
		a, changed, err = s.CloseAlert(ctx, by.Scope, id, v, note, seen)
		return changed, err
	})
	return a, err
}

// change chạy do trên kho cảnh báo trong giao dịch của một dòng kiểm toán. do báo không đổi gì thì giao dịch bị huỷ
// và không có dòng.
func (t auditedTriage) change(ctx context.Context, by Caller, action, id string, detail any, do func(*alert.Store) (bool, error)) error {
	return audit.Do(ctx, t.db, func(tx pgx.Tx) (audit.Entry, error) {
		changed, err := do(alert.NewStore(tx))
		if err == nil && !changed {
			err = audit.ErrNoChange
		}
		return audit.Entry{
			Actor: by.Actor, Action: action, Object: id, Result: audit.OK,
			ClientIP: by.ClientIP, RequestID: by.RequestID, Detail: detail,
		}, err
	})
}
