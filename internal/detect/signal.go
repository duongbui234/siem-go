package detect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
)

// Tín hiệu (LLD 09 mục 3.4, ADR-0036 mục 5): mỗi lần luật khớp để lại một sự kiện tìm được như log, kể cả khi không
// thành cảnh báo. Ghi hai hệ không có giao dịch chung: sự kiện vào Kafka trước, rồi mới dời mốc ở PostgreSQL. Chết ở
// giữa thì lần sau ghi lại đúng mã và phiên bản đó, kho có hai bản giống nhau và người đọc giữ một (INV-05).

// Signal là một lần khớp cần ghi thành sự kiện.
type Signal struct {
	ID          ids.SignalID // cũng là event_id của sự kiện
	RuleID      string
	RuleVersion int32
	RuleName    string
	Severity    alert.Severity
	// Entity là một hay hai trường thực thể, như cảnh báo.
	Entity      []ids.EntityField
	WindowStart time.Time
	WindowEnd   time.Time
	Count       int64 // số sự kiện khớp của cả cửa sổ lúc tính
	// Revision là 1 ở lần ghi đầu, tăng một mỗi lần ghi lại. Người đọc giữ bản mới nhất.
	Revision int32
	// Origin là các nguồn đã làm nên lần khớp; quyền xem tín hiệu xét theo chúng (query.Sources.Allows).
	Origin []string
}

// SignalSink ghi tín hiệu ra kho sự kiện. detect khai nó ở đây; app nối Kafka vào.
type SignalSink interface {
	// WriteSignals trả nil chỉ khi MỌI tín hiệu đã bền, vì ngay sau đó mốc của luật được dời qua chúng. Gọi đồng thời
	// được, và trả về khi ctx huỷ. Lỗi nên là *SinkError để sức khoẻ của luật nói được vì sao.
	WriteSignals(ctx context.Context, signals []Signal) error
}

// SinkError là lý do tín hiệu chưa ghi được. Mốc của luật đứng yên và lần sau tính lại.
type SinkError struct {
	Full bool // hàng đợi đầy tới ngưỡng dừng ghi, không phải không tới được Kafka
	Err  error
}

// Error nói loại và lỗi gốc.
func (e *SinkError) Error() string { return "write signals: " + e.Kind() + ": " + e.Err.Error() }

// Unwrap trả lỗi gốc.
func (e *SinkError) Unwrap() error { return e.Err }

// Kind là nhãn metric và chữ ghi vào rule_state.last_error: chữ cố định, không mang gì của log (T-17).
func (e *SinkError) Kind() string {
	if e.Full {
		return "kafka-full"
	}
	return "kafka-unavailable"
}

const (
	knownSignals = `SELECT signal_id, written, revision FROM siem.rule_signals WHERE signal_id = ANY($1)`
	// old.signal_id IS NULL (PostgreSQL 18) phân biệt tín hiệu mới với lần ghi lại. Điều kiện revision để một lần chạy
	// cũ không kéo lùi dòng.
	saveSignal = `INSERT INTO siem.rule_signals AS s (signal_id, rule_id, window_end, written, revision)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (signal_id) DO UPDATE SET written = EXCLUDED.written, revision = EXCLUDED.revision
WHERE s.revision < EXCLUDED.revision
RETURNING old.signal_id IS NULL`
	// Cửa sổ cũ hơn maxEventAge (96 giờ) không được tính lại, nên dòng của nó không còn ai hỏi.
	oldSignals = `DELETE FROM siem.rule_signals WHERE window_end < now() - interval '8 days'`
)

// PendingSignals trả những tín hiệu của firings cần ghi: chưa ghi lần nào, hay số đếm đã gấp đôi số ghi lần trước. Cửa sổ
// đang mở được tính mỗi chu kỳ; ghi lại mỗi lần số đếm đổi thì một cửa sổ 24 giờ ra hàng nghìn dòng cho một tín hiệu.
// Chỉ đọc: việc nhớ đã ghi nằm ở Commit, sau khi Kafka đã nhận.
func (s *PostgresState) PendingSignals(ctx context.Context, firings []alert.Firing) ([]Signal, error) {
	all := make([]ids.SignalID, len(firings))
	keys := make([][]byte, len(firings))
	for i, f := range firings {
		all[i] = ids.ScheduledSignalID(s.install, f.RuleID, f.Entity, f.WindowStart)
		keys[i] = all[i][:]
	}
	rows, err := s.db.Query(ctx, knownSignals, keys)
	if err != nil {
		return nil, fmt.Errorf("read rule signals: %w", err)
	}
	type seen struct {
		written  int64
		revision int32
	}
	known := map[ids.SignalID]seen{}
	var (
		key []byte
		row seen
	)
	if _, err := pgx.ForEachRow(rows, []any{&key, &row.written, &row.revision}, func() error {
		known[ids.SignalID(key)] = row
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read rule signals: %w", err)
	}
	var out []Signal
	for i, f := range firings {
		prev, ok := known[all[i]]
		if ok && f.EventCount < 2*prev.written {
			continue
		}
		out = append(out, Signal{
			ID: all[i], RuleID: f.RuleID, RuleVersion: f.RuleVersion, RuleName: f.RuleName, Severity: f.Severity,
			Entity: f.Entity, WindowStart: f.WindowStart, WindowEnd: f.WindowEnd, Count: f.EventCount,
			Revision: prev.revision + 1, Origin: f.SourceIDs,
		})
	}
	return out, nil
}

// saveSignals nhớ trong giao dịch tx những tín hiệu đã vào Kafka, và trả số tín hiệu mới.
func saveSignals(ctx context.Context, tx pgx.Tx, signals []Signal) (int, error) {
	created := 0
	for _, sig := range signals {
		var fresh bool
		err := tx.QueryRow(ctx, saveSignal, sig.ID[:], sig.RuleID, sig.WindowEnd, sig.Count, sig.Revision).Scan(&fresh)
		switch {
		case errors.Is(err, pgx.ErrNoRows): // đã có bản mới hơn: không có gì để nhớ
		case err != nil:
			return 0, fmt.Errorf("record rule signal: %w", err)
		case fresh:
			created++
		}
	}
	return created, nil
}
