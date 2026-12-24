package detect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là phần đọc và tính của một lần chạy (LLD 04 mục 3.9, bước 2 tới 5). Nó không ghi gì: mọi
// thứ cần ghi trả về trong Result, để PostgresState ghi trong một giao dịch cùng việc dời mốc.

// EventStore là những gì một lần chạy cần ở kho sự kiện. detect khai nó ở đây và chỉ dùng kiểu của
// query, nên không biết kho là gì; app đưa hiện thực ClickHouse vào. Mọi phương thức gọi đồng thời
// được, trả về ngay khi ctx huỷ, và đọc không xong thì trả lỗi chứ không trả phần dở.
type EventStore interface {
	query.Scanner
	query.Aggregator
	// Now trả giờ của máy đóng dấu ingest_time.
	Now(ctx context.Context) (time.Time, error)
	// TouchedWindows trả đầu các cửa sổ rộng size, canh theo epoch, có sự kiện nhận trong khoảng
	// ingest, khớp filter và có giờ từ oldest trở đi; xếp tăng dần. Được trả thừa cửa sổ.
	TouchedWindows(ctx context.Context, filter query.Expr, ingest query.TimeRange, oldest time.Time, size time.Duration) ([]time.Time, error)
	// TooOld trả bằng chứng của các sự kiện cùng điều kiện nhưng có giờ trước oldest; zero khi
	// không có.
	TooOld(ctx context.Context, filter query.Expr, ingest query.TimeRange, oldest time.Time) (query.Evidence, error)
}

// Các khoảng của một lần chạy (ADR-0027, LLD 04 mục 5).
const (
	// lookback là phần xét lại trước mốc: một sự kiện mang ingest_time trước mốc vẫn có thể ghi
	// xong sau lần đọc trước (khối đang ghi dở, hai máy lệch giờ nhẹ).
	lookback = 2 * time.Minute
	// maxClockSkew là chênh tối đa giữa đồng hồ kho sự kiện và PostgreSQL. Quá chừng này thì mốc
	// không còn nghĩa: dời nó có thể nhảy qua sự kiện chưa xét.
	maxClockSkew = 5 * time.Second
	// maxEventAge: cửa sổ cũ hơn chừng này không được tính lại.
	maxEventAge = 96 * time.Hour
)

// Loại và lý do của khoảng hở (cột kind và reason của rule_gaps).
const (
	gapEventWindow = "event_window" // from, to là giờ sự kiện
	reasonTooOld   = "too_old"
)

// ErrClockSkew là lỗi khi đồng hồ kho sự kiện lệch quá xa đồng hồ PostgreSQL. Người vận hành phải
// sửa giờ; trong lúc đó mốc đứng yên.
var ErrClockSkew = errors.New("event store clock is more than 5s away from the PostgreSQL clock")

// windowEvaluator tính luật trên một kho sự kiện. Không giữ trạng thái nên dùng đồng thời được.
type windowEvaluator struct{ events EventStore }

// NewEvaluator trả bộ tính cửa sổ đọc từ events.
func NewEvaluator(events EventStore) Evaluator { return windowEvaluator{events: events} }

// Evaluate xét các sự kiện kho nhận trong [mark − 2 phút, giờ kho), tìm những cửa sổ theo giờ sự
// kiện mà chúng chạm, rồi tính lại trọn từng cửa sổ. Tính lại cả cửa sổ chứ không cộng phần mới: số
// đếm không phụ thuộc đã chạy mấy lần, nên chạy lại sau sập là vô hại (INV-05), và sự kiện tới muộn
// vẫn được tính (INV-07).
//
// Trả ErrClockSkew khi đồng hồ kho lệch now quá 5 giây, hay lỗi của kho. Có lỗi thì Result rỗng:
// không ghi một nửa lần chạy. Chặn tới khi xong hay ctx bị huỷ.
func (w windowEvaluator) Evaluate(ctx context.Context, r Rule, mark, now time.Time) (Result, error) {
	clock, err := w.events.Now(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read event store clock: %w", err)
	}
	if skew := clock.Sub(now); skew.Abs() > maxClockSkew {
		return Result{}, fmt.Errorf("%w: difference %s", ErrClockSkew, skew.Round(time.Millisecond))
	}
	ingest := query.TimeRange{From: mark.Add(-lookback), To: clock}
	oldest := clock.Add(-maxEventAge)
	windows, err := w.events.TouchedWindows(ctx, r.Plan.Filter, ingest, oldest, r.Window)
	if err != nil {
		return Result{}, fmt.Errorf("find touched windows: %w", err)
	}
	tooOld, err := w.events.TooOld(ctx, r.Plan.Filter, ingest, oldest)
	if err != nil {
		return Result{}, fmt.Errorf("find events too old to evaluate: %w", err)
	}
	res := Result{CoveredUntil: clock}
	if tooOld.Events > 0 {
		// to_time không tính đầu cuối, nên cộng một mili giây (độ chính xác của cột time).
		res.Gaps = append(res.Gaps, Gap{
			RuleID: r.ID, Kind: gapEventWindow, Reason: reasonTooOld,
			From: tooOld.First, To: tooOld.Last.Add(time.Millisecond),
		})
	}
	store := query.Store{Scanner: w.events, Aggregator: w.events}
	for _, start := range windows {
		t, err := query.Run(ctx, store, r.Plan, query.TimeRange{From: start, To: start.Add(r.Window)}, query.DefaultLimits())
		if err != nil {
			return Result{}, fmt.Errorf("evaluate window %s: %w", start.Format(time.RFC3339), err)
		}
		res.Firings = append(res.Firings, firings(r, start, t)...)
	}
	return res, nil
}

// firings đổi bảng của một cửa sổ thành cảnh báo: mỗi nhóm qua được where là một cảnh báo. Thực thể
// là giá trị các trường by, kể cả giá trị rỗng: thiếu trường không được làm luật im (ADR-0036).
func firings(r Rule, start time.Time, t query.Table) []alert.Firing {
	by := r.Plan.Stats.By
	out := make([]alert.Firing, len(t.Rows))
	for i, row := range t.Rows {
		entity := make([]ids.EntityField, len(by))
		for j, f := range by {
			entity[j] = ids.EntityField{Name: f.String(), Value: row[j]}
		}
		e := t.Evidence[i]
		out[i] = alert.Firing{
			RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, RuleQuery: r.Query,
			Entity:      entity,
			WindowStart: start, WindowEnd: start.Add(r.Window),
			EventCount:     int64(e.Events), //nolint:gosec // G115: số dòng của một cửa sổ
			FirstEventTime: e.First, LastEventTime: e.Last, SourceIDs: e.Sources,
		}
	}
	return out
}
