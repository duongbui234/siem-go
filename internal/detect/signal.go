package detect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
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
	// Exception là ngoại lệ đang chặn tín hiệu; uuid.Nil là không bị chặn.
	Exception uuid.UUID
	// Event và At chỉ có ở tín hiệu của luật khớp từng sự kiện: mã và giờ của sự kiện. At zero là tín hiệu của một cửa
	// sổ, mang giờ đầu cửa sổ.
	Event ids.EventID
	At    time.Time
	// Lookups là các bảng tra và số bản mà matcher đã đọc khi khớp; chỉ có ở tín hiệu của luật khớp từng sự kiện có tra
	// bảng. Nó chỉ vào sự kiện của tín hiệu, không vào PostgreSQL.
	Lookups []query.TableUse
	// FeedHits là các dòng của bảng danh sách tải đã khớp; chỉ có ở tín hiệu của luật khớp từng sự kiện. Như Lookups, nó
	// chỉ vào sự kiện của tín hiệu.
	FeedHits []FeedHit
	// EmptyEntity: sự kiện không có giá trị nào ở các trường thực thể. Sức khoẻ của luật đếm chúng: một luật mà phần lớn
	// tín hiệu không nói được "ai" thì trường thực thể của nó sai.
	EmptyEntity bool
	// First: cửa sổ này của thực thể này chưa từng có tín hiệu nào. PendingSignals đặt; Commit dùng nó để đếm số cửa sổ
	// một cảnh báo đã nhập, vì luật khớp từng sự kiện thêm tín hiệu vào cùng cửa sổ qua nhiều lần chạy.
	First bool
}

// slot là một cửa sổ của một thực thể.
type slot struct {
	entity [32]byte
	start  int64
}

// unnamed cho biết thực thể không có giá trị nào: lần khớp không nói được "ai".
func unnamed(entity []ids.EntityField) bool {
	return !slices.ContainsFunc(entity, func(e ids.EntityField) bool { return e.Value != "" })
}

// slotOf trả slot của entity và cửa sổ bắt đầu lúc start.
func slotOf(entity []ids.EntityField, start time.Time) slot {
	return slot{ids.EntityHash(entity), start.UnixNano()}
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
	knownSignals = `SELECT signal_id, written, revision, exception_id IS NOT NULL FROM siem.rule_signals WHERE signal_id = ANY($1)`
	// old.signal_id IS NULL (PostgreSQL 18) phân biệt tín hiệu mới với lần ghi lại; old.exception_id cho biết nó vừa mới bị
	// chặn. Điều kiện revision để một lần chạy cũ không kéo lùi dòng.
	saveSignal = `INSERT INTO siem.rule_signals AS s (signal_id, rule_id, window_end, written, revision, exception_id)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (signal_id) DO UPDATE SET written = EXCLUDED.written, revision = EXCLUDED.revision, exception_id = EXCLUDED.exception_id
WHERE s.revision < EXCLUDED.revision
RETURNING old.signal_id IS NULL, old.exception_id IS NULL AND new.exception_id IS NOT NULL`
	countHit = `UPDATE siem.exceptions SET hits = hits + $2, last_hit_at = now() WHERE exception_id = $1`
	// Giữ 32 ngày vì dò lùi (ADR-0062) nhìn lại 30 ngày và bỏ những sự kiện đã có tín hiệu: xoá sớm hơn thì một sự kiện
	// đã báo lúc nó tới lại thành "phát hiện muộn". Đường theo lịch không tính lại cửa sổ cũ hơn maxEventAge (96 giờ) nên
	// không cần lâu vậy. Điều kiện created_at là cho luật tức thời: sự kiện tới muộn cả tuần vẫn được xét, và dòng của nó
	// phải còn đó khi Kafka đưa lại đúng lô ấy, nếu không thì số sự kiện của cảnh báo được cộng hai lần.
	oldSignals = `DELETE FROM siem.rule_signals
WHERE window_end < now() - interval '32 days' AND created_at < now() - interval '32 days'`
)

// PendingSignals trả những tín hiệu cần ghi trong số: một tín hiệu cho mỗi lần khớp ở firings (luật có stats), và
// matches (luật khớp từng sự kiện). Cần ghi là chưa ghi lần nào, số đếm đã gấp đôi số ghi lần trước, hay trạng thái bị
// chặn đã đổi (ngoại lệ mới tạo, hết hạn hay bị tắt). Cửa sổ đang mở được tính mỗi chu kỳ; ghi lại mỗi lần số đếm đổi thì
// một cửa sổ 24 giờ ra hàng nghìn dòng cho một tín hiệu. Chỉ đọc: việc nhớ đã ghi nằm ở Commit, sau khi Kafka đã nhận.
func (s *PostgresState) PendingSignals(ctx context.Context, firings []alert.Firing, matches []Signal) ([]Signal, error) {
	all := make([]Signal, 0, len(firings)+len(matches))
	for _, f := range firings {
		all = append(all, Signal{
			ID: ids.ScheduledSignalID(s.install, f.RuleID, f.Entity, f.WindowStart), RuleID: f.RuleID, RuleVersion: f.RuleVersion,
			RuleName: f.RuleName, Severity: f.Severity, Entity: f.Entity, WindowStart: f.WindowStart, WindowEnd: f.WindowEnd,
			Count: f.EventCount, Origin: f.SourceIDs, Exception: f.Exception, EmptyEntity: unnamed(f.Entity),
		})
	}
	for _, m := range matches {
		m.ID = ids.InstantSignalID(s.install, m.RuleID, m.Event)
		all = append(all, m)
	}
	keys := make([][]byte, len(all))
	for i := range all {
		keys[i] = all[i].ID[:]
	}
	rows, err := s.db.Query(ctx, knownSignals, keys)
	if err != nil {
		return nil, fmt.Errorf("read rule signals: %w", err)
	}
	type seen struct {
		written  int64
		revision int32
		blocked  bool
	}
	known := map[ids.SignalID]seen{}
	var (
		key []byte
		row seen
	)
	if _, err := pgx.ForEachRow(rows, []any{&key, &row.written, &row.revision, &row.blocked}, func() error {
		known[ids.SignalID(key)] = row
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read rule signals: %w", err)
	}
	before := map[slot]bool{}
	for _, sig := range all {
		if _, ok := known[sig.ID]; ok {
			before[slotOf(sig.Entity, sig.WindowStart)] = true
		}
	}
	var out []Signal
	for _, sig := range all {
		prev, ok := known[sig.ID]
		if ok && sig.Count < 2*prev.written && prev.blocked == (sig.Exception != uuid.Nil) {
			continue
		}
		sig.Revision, sig.First = prev.revision+1, !before[slotOf(sig.Entity, sig.WindowStart)]
		out = append(out, sig)
	}
	return out, nil
}

// saveSignals nhớ trong giao dịch tx những tín hiệu đã vào Kafka, cộng số lần chặn cho ngoại lệ, và trả mã những tín
// hiệu mới (ghi lần đầu) cùng số tín hiệu mới mà bị chặn ngay. Số lần chặn chỉ cộng khi một tín hiệu vừa chuyển sang bị chặn, nên tính lại cùng
// cửa sổ không đếm thêm.
func saveSignals(ctx context.Context, tx pgx.Tx, signals []Signal) (created map[ids.SignalID]bool, suppressed int, err error) {
	created = map[ids.SignalID]bool{}
	hits := map[uuid.UUID]int64{}
	if len(signals) == 0 {
		return created, 0, nil
	}
	// Một lượt đi về cho cả tập: một bước dò lùi ghi tới hàng trăm nghìn dấu trong một giao dịch đang khoá dòng việc.
	batch := &pgx.Batch{}
	for _, sig := range signals {
		var exception *uuid.UUID
		if sig.Exception != uuid.Nil {
			exception = &sig.Exception
		}
		batch.Queue(saveSignal, sig.ID[:], sig.RuleID, sig.WindowEnd, sig.Count, sig.Revision, exception).QueryRow(func(row pgx.Row) error {
			var fresh, blocked bool
			err := row.Scan(&fresh, &blocked)
			switch {
			case errors.Is(err, pgx.ErrNoRows): // đã có bản mới hơn: không có gì để nhớ
				return nil
			case err != nil:
				return err
			}
			if fresh {
				created[sig.ID] = true
				if blocked {
					suppressed++
				}
			}
			if blocked {
				hits[sig.Exception]++
			}
			return nil
		})
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return nil, 0, fmt.Errorf("record rule signals: %w", err)
	}
	// Theo thứ tự mã: hai luật cùng chạm hai ngoại lệ cho mọi luật thì khoá chúng theo cùng một thứ tự, không khoá chéo.
	for _, id := range slices.SortedFunc(maps.Keys(hits), func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) }) {
		if _, err := tx.Exec(ctx, countHit, id, hits[id]); err != nil {
			return nil, 0, fmt.Errorf("count exception hits: %w", err)
		}
	}
	return created, suppressed, nil
}
