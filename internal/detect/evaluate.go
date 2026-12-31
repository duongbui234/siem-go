package detect

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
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
	// TouchedWindows trả đầu các khoảng rộng size, canh theo epoch, có sự kiện nhận trong khoảng
	// ingest, khớp filter và có giờ từ oldest trở đi; xếp tăng dần. Được trả thừa. Luật hỏi nó theo bước rồi suy ra các
	// cửa sổ bị chạm.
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
	// catchUpSlice: trễ quá chừng này thì bù từng khúc, mỗi khúc một giao dịch, để cảnh báo của hiện
	// tại không phải chờ hết phần cũ và một lần sập không mất công cả đợt.
	catchUpSlice = time.Hour
	// maxCatchUp: phần trễ cũ hơn chừng này bị bỏ thành khoảng hở.
	maxCatchUp = 72 * time.Hour
	// maxAlertsPerRun: trần cảnh báo một lần chạy, để một đợt ngập log không thành một giao dịch và
	// một hàng đợi cảnh báo không ai đọc nổi (ADR-0034).
	maxAlertsPerRun = 2000
)

// Loại và lý do của khoảng hở (cột kind và reason của rule_gaps). Chỉ bỏ dữ liệu khi thử lại không
// giúp được (LLD 04 mục 3.9).
const (
	gapIngestRange = "ingest_range" // from, to là giờ kho nhận
	gapEventWindow = "event_window" // from, to là giờ sự kiện

	reasonCatchUp        = "catch_up_limit"   // trễ quá 72 giờ
	reasonTooOld         = "too_old"          // giờ sự kiện cũ hơn 96 giờ
	reasonLimit          = "limit"            // cửa sổ quá trần số dòng
	reasonTooManyGroups  = "too_many_groups"  // cửa sổ quá 100.000 nhóm
	reasonTooManyResults = "too_many_results" // lần chạy quá 2.000 lần khớp
	// reasonTooManyEntities: trần cắt mất cả những thực thể không còn lần khớp nào, nên luật không phủ hết.
	reasonTooManyEntities = "too_many_entities"
	// reasonTooManyEvents: cửa sổ của luật khớp từng sự kiện quá trần số dòng được đọc. Phần cũ nhất không ai nhìn, kể cả
	// thực thể chỉ có ở đó, nên cũng là "không phủ hết".
	reasonTooManyEvents = "too_many_events"
	reasonPaused        = "paused" // luật tạm dừng hay về nháp; bật lại không chạy bù
	// reasonBroken: luật tức thời không chạy được, vì bảng tra nó đọc thiếu hay phần mềm không đọc được câu, nên sự kiện
	// trong quãng đó không được xét.
	reasonBroken = "rule_broken"
)

// ErrClockSkew là lỗi khi đồng hồ kho sự kiện lệch quá xa đồng hồ PostgreSQL. Người vận hành phải
// sửa giờ; trong lúc đó mốc đứng yên.
var ErrClockSkew = errors.New("event store clock is more than 5s away from the PostgreSQL clock")

// windowEvaluator tính luật trên một kho sự kiện. Không giữ trạng thái nên dùng đồng thời được.
type windowEvaluator struct {
	events EventStore
	// sources là các nguồn mà bên chạy luật được đọc: mọi nguồn với jobs, phạm vi của người bấm khi thử luật. Mỗi luật đọc
	// phần readable của nó.
	sources query.Sources
	// gathered đọc giờ vào kho mà việc gom lần đầu thấy đã đi tới; nil thì bộ tính không chạy được luật đọc first_seen_*.
	gathered func(context.Context) (time.Time, error)
}

// EvaluatorOption chỉnh một bộ tính cửa sổ của NewEvaluator.
type EvaluatorOption func(*windowEvaluator)

// WithGatheredUpTo cho bộ tính biết việc gom lần đầu thấy đã đi tới giờ vào kho nào (GatheredUpTo). Luật đọc first_seen_*
// chỉ xét sự kiện vào kho trước mốc đó (ADR-0061, LLD 14 mục 3.5): xét sớm hơn thì khoá chưa gom trông như mới. upTo trả
// giờ zero khi việc gom chưa chạy lần nào. Bộ tính không có lựa chọn này trả lỗi cho luật đọc first_seen_*, để một dây nối
// thiếu lộ ra ngay chứ không thành kết quả sai lặng lẽ.
func WithGatheredUpTo(upTo func(context.Context) (time.Time, error)) EvaluatorOption {
	return func(w *windowEvaluator) { w.gathered = upTo }
}

// readable trả phần của sources mà luật r được đọc. Hai nguồn do chính siem-go ghi được đối xử riêng:
//
// Tín hiệu thì không luật nào đọc: một luật lọc rộng sẽ đếm chính những lần khớp của nó.
//
// Nhật ký kiểm toán thì chỉ luật nêu đích danh source_id=audit mới đọc (LLD 10 mục 3.13, T-68). Luật dò mật khẩu SSH lọc
// theo lớp đăng nhập, nên không có quy tắc này thì kẻ đang dò SSH chỉ cần đăng nhập sai vào siem-go một lần là cảnh báo
// của họ mang thêm nguồn "audit", và biến khỏi màn hình của mọi người trực không có audit.read.
func readable(r Rule, sources query.Sources) query.Sources {
	if r.Plan.Names(query.FieldSourceID, query.AuditSource) {
		return sources.Without(query.FindingsSource)
	}
	return sources.Without(query.FindingsSource, query.AuditSource)
}

// NewEvaluator trả bộ tính cửa sổ đọc từ events.
func NewEvaluator(events EventStore, opts ...EvaluatorOption) Evaluator {
	w := windowEvaluator{events: events, sources: query.AllSources()}
	for _, o := range opts {
		o(&w)
	}
	return w
}

// Evaluate xét các sự kiện kho nhận trong [mark − 2 phút, giờ kho), tìm những cửa sổ theo giờ sự
// kiện mà chúng chạm, rồi tính lại trọn từng cửa sổ. Tính lại cả cửa sổ chứ không cộng phần mới: số
// đếm không phụ thuộc đã chạy mấy lần, nên chạy lại sau sập là vô hại (INV-05), và sự kiện tới muộn
// vẫn được tính (INV-07).
//
// Luật "ít hơn N" (WaitsForClose) chỉ tính cửa sổ đã đóng và đã chờ đủ wait: cửa sổ đang mở lúc nào cũng "ít". Danh sách
// cửa sổ đã xét đủ nằm trong Result.Closed, cho vòng lập lịch biết cảnh báo nào không còn lần khớp nào sau lưng.
//
// Trễ quá 1 giờ thì chỉ xét 2 phút gần nhất và một khúc 1 giờ kể từ mốc, đặt More để được chạy tiếp
// ngay. Trễ quá 72 giờ thì phần cũ nhất thành khoảng hở.
//
// Luật đọc first_seen_* chỉ đọc sự kiện mà việc gom đã đi qua: "giờ kho" ở trên thay bằng mốc gom khi mốc đó cũ hơn, và
// câu tính của từng cửa sổ cũng bỏ sự kiện vào kho sau mốc đó. Mốc gom còn chưa tới mốc của luật (chưa gom lần nào, luật vừa tạo hay vừa bật lại) thì lần này không xét gì và mốc đứng.
//
// Trả ErrClockSkew khi đồng hồ kho lệch now quá 5 giây, *query.LimitError khi kho hết giờ hay hết bộ
// nhớ (thử lại có thể được, nên mốc đứng), hay lỗi của kho. Có lỗi thì Result rỗng: không ghi một nửa
// lần chạy. Chặn tới khi xong hay ctx bị huỷ.
func (w windowEvaluator) Evaluate(ctx context.Context, r Rule, mark, now time.Time) (Result, error) {
	clock, err := w.events.Now(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("read event store clock: %w", err)
	}
	if skew := clock.Sub(now); skew.Abs() > maxClockSkew {
		return Result{}, fmt.Errorf("%w: difference %s", ErrClockSkew, skew.Round(time.Millisecond))
	}
	if mark.Sub(clock) > maxClockSkew {
		// Mốc ở tương lai: đồng hồ máy vừa bị chỉnh lùi, và cả hai kho cùng lùi nên phép so ở trên không thấy gì. Mốc không bao giờ lùi theo (LLD 04 mục 3.9), nên tới khi đồng hồ đuổi kịp nó thì mỗi lần chạy xét một chu kỳ gần nhất. Bám đúng mốc thì khoảng phải xét là
		// một khoảng ngược, và luật mù mà vẫn báo là chạy tốt.
		mark = clock.Add(-r.Every)
	}
	if r.Plan.ReadsSeen() {
		// Sau bước trên, để "mốc ở tương lai" vẫn nói về đồng hồ kho chứ không về việc gom đang chậm.
		upTo, wait, err := w.seenBound(ctx, mark)
		if err != nil {
			return Result{}, err
		}
		if wait {
			return Result{CoveredUntil: mark}, nil
		}
		if upTo.Before(clock) {
			clock = upTo
		}
		// Cửa sổ bị chạm được tính lại trọn theo giờ sự kiện, nên chặn cả câu tính: sự kiện vào kho sau mốc gom có thể mang
		// khoá chưa gom, tuổi tính ra nhỏ hơn thật (LLD 14 mục 3.2). r là bản chép, luật của người gọi không đổi.
		r.Plan = r.Plan.IngestedBefore(clock)
	}
	res := Result{CoveredUntil: clock}
	if clock.Sub(mark) > maxCatchUp {
		skipped := clock.Add(-maxCatchUp)
		res.Gaps = append(res.Gaps, Gap{RuleID: r.ID, Kind: gapIngestRange, Reason: reasonCatchUp, From: mark, To: skipped})
		mark = skipped
	}
	ranges := []query.TimeRange{{From: mark.Add(-lookback), To: clock}}
	if clock.Sub(mark) > catchUpSlice {
		res.CoveredUntil, res.More = mark.Add(catchUpSlice), true
		ranges = []query.TimeRange{{From: clock.Add(-lookback), To: clock}, {From: mark.Add(-lookback), To: res.CoveredUntil}}
	}
	oldest := clock.Add(-maxEventAge)
	windows, err := w.touched(ctx, r, ranges, oldest, &res)
	if err != nil {
		return Result{}, err
	}
	if r.WaitsForClose() {
		windows = closedOnly(r, windows, ranges, clock, oldest)
	}
	compute := w.windows
	if r.Instant() {
		compute = w.matched
	}
	if err := compute(ctx, r, windows, &res); err != nil {
		return Result{}, err
	}
	return res, nil
}

// seenBound trả giờ vào kho mà luật đọc first_seen_* được xét tới. wait = true khi việc gom chưa đi tới mốc mark của luật:
// xét lúc này là xét những sự kiện mà khoá của chúng có thể chưa gom, hay lùi về trước một mốc bật lại (INV-06).
func (w windowEvaluator) seenBound(ctx context.Context, mark time.Time) (upTo time.Time, wait bool, err error) {
	if w.gathered == nil {
		return time.Time{}, false, errors.New("this process cannot read how far the first-seen history goes")
	}
	if upTo, err = w.gathered(ctx); err != nil {
		return time.Time{}, false, err
	}
	return upTo, upTo.IsZero() || mark.After(upTo), nil
}

// Recount cài Evaluator: chạy câu của luật bỏ "where" trên từng quãng, rồi lấy dòng của đúng thực thể. Cùng bộ lọc,
// cùng cách gom và cùng đường đọc với lần tính cửa sổ, nên số đếm là số event_id khác nhau (INV-11). Span.Only giới hạn
// nguồn được đếm. Các quãng trùng nhau cả khoảng lẫn nguồn (nhiều cảnh báo sinh cùng một cửa sổ) chỉ hỏi kho một lần.
//
// Quãng quá trần số dòng, hay thực thể bị trần nhóm bỏ ra, để nil. Lỗi khác của kho làm cả lần chạy hỏng như ở Evaluate.
func (w windowEvaluator) Recount(ctx context.Context, r Rule, spans []alert.Span) ([]*alert.Recount, error) {
	if r.Instant() {
		return w.recountMatched(ctx, r, spans)
	}
	plan := *r.Plan // bản chép nông: chỉ thay Having
	plan.Having = nil
	store := query.Store{Scanner: w.events, Aggregator: w.events}
	limits := query.DefaultLimits()
	limits.LargestGroups = true
	type interval struct {
		from, to int64
		only     string // các nguồn của Span.Only nối bằng dấu phẩy, thứ không có trong mã nguồn; rỗng là mọi nguồn
	}
	same := map[interval][]int{}
	var order []interval
	for i, s := range spans {
		k := interval{s.From.UnixNano(), s.To.UnixNano(), strings.Join(s.Only, ",")}
		if _, ok := same[k]; !ok {
			order = append(order, k)
		}
		same[k] = append(same[k], i)
	}
	out := make([]*alert.Recount, len(spans))
	for _, k := range order {
		first := spans[same[k][0]]
		sources := countedSources(r, first.Only)
		t, err := query.Run(ctx, store, &plan, query.TimeRange{From: first.From, To: first.To}, sources, limits)
		if limit, ok := errors.AsType[*query.LimitError](err); ok && limit.Limit == query.LimitRows {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("count events of merged alerts: %w", err)
		}
		rows := make(map[[2]string]int, len(t.Rows)) // một hay hai trường thực thể (ADR-0034)
		for i, row := range t.Rows {
			var key [2]string
			copy(key[:], row[:len(plan.Stats.By)])
			rows[key] = i
		}
		for _, i := range same[k] {
			var key [2]string
			for j, field := range spans[i].Entity {
				key[j] = field.Value
			}
			if row, ok := rows[key]; ok {
				e := t.Evidence[row]
				out[i] = &alert.Recount{
					AlertID: spans[i].AlertID, Sources: e.Sources, Closed: spans[i].Only != nil,
					Events: int64(e.Events), //nolint:gosec // G115: số sự kiện của một quãng
				}
			}
		}
	}
	return out, nil
}

// countedSources là các nguồn mà một lần đếm lại cho luật r được đọc: mọi nguồn, hay chỉ only khi cảnh báo đã đóng; cả
// hai đều qua readable, như lần tính cửa sổ.
func countedSources(r Rule, only []string) query.Sources {
	if only == nil {
		return readable(r, query.AllSources())
	}
	// Phạm vi đếm, không phải quyền: luật đọc first_seen_* vẫn đếm lại được cảnh báo đã đóng.
	return readable(r, query.CountingSources(only))
}

// covering trả mọi cửa sổ của r chứa sự kiện của các bước steps, mỗi cửa sổ một lần, xếp tăng dần: sự kiện của bước b
// nằm trong mọi cửa sổ bắt đầu ở b − k×step còn trùm tới b, tức k×step < window.
func covering(r Rule, steps []time.Time) []time.Time {
	var windows []time.Time
	step := r.step()
	for _, b := range steps {
		for back := time.Duration(0); back < r.Window; back += step {
			windows = append(windows, b.Add(-back))
		}
	}
	slices.SortFunc(windows, time.Time.Compare)
	return slices.CompactFunc(windows, time.Time.Equal)
}

// touched trả hợp của các cửa sổ mà sự kiện nhận trong ranges chạm tới, mỗi cửa sổ một lần, xếp tăng
// dần, và thêm vào res khoảng hở cho sự kiện có giờ trước oldest. Kho trả các bước bị chạm, covering đổi thành cửa sổ.
func (w windowEvaluator) touched(ctx context.Context, r Rule, ranges []query.TimeRange, oldest time.Time, res *Result) ([]time.Time, error) {
	var steps []time.Time
	for _, ingest := range ranges {
		found, err := w.events.TouchedWindows(ctx, r.Plan.Filter, ingest, oldest, r.step())
		if err != nil {
			return nil, fmt.Errorf("find touched windows: %w", err)
		}
		steps = append(steps, found...)
		tooOld, err := w.events.TooOld(ctx, r.Plan.Filter, ingest, oldest)
		if err != nil {
			return nil, fmt.Errorf("find events too old to evaluate: %w", err)
		}
		if tooOld.Events > 0 {
			// to_time không tính đầu cuối, nên cộng một mili giây (độ chính xác của cột time).
			res.Gaps = append(res.Gaps, Gap{
				RuleID: r.ID, Kind: gapEventWindow, Reason: reasonTooOld,
				From: tooOld.First, To: tooOld.Last.Add(time.Millisecond),
			})
		}
	}
	return covering(r, steps), nil
}

// closedOnly đổi các cửa sổ bị chạm thành các cửa sổ một luật "ít hơn N" được tính lúc clock: cửa sổ bị chạm mà đã đóng
// và chờ đủ (đầu + window + wait ≤ clock, tức vừa có log tới muộn), cộng mọi cửa sổ tới lượt trong lần chạy này, tức
// đầu + window + wait rơi vào một khoảng của ranges. Các khoảng nối nhau từ lần chạy trước sang lần này, nên cửa sổ nào
// cũng tới lượt. Cửa sổ tới lượt tính bằng số học thay vì hỏi kho bước nào có sự kiện: cửa sổ rỗng chỉ ra một câu không
// dòng nào, còn hỏi kho theo giờ sự kiện cần thêm một câu nữa mà không bớt được gì khi log đến đều.
//
// Đầu cửa sổ canh theo epoch bằng mili giây, đúng như TouchedWindows. Cửa sổ bắt đầu trước oldest không tính. Kết quả
// xếp tăng dần, không trùng.
func closedOnly(r Rule, touched []time.Time, ranges []query.TimeRange, clock, oldest time.Time) []time.Time {
	age := r.Window + r.Wait // từ đầu cửa sổ tới lúc được tính
	out := slices.DeleteFunc(touched, func(s time.Time) bool { return s.Add(age).After(clock) })
	step := r.step().Milliseconds()
	for _, rng := range ranges {
		from := rng.From.Add(-age)
		if from.Before(oldest) {
			from = oldest
		}
		first := from.UnixMilli() / step * step
		if first < from.UnixMilli() {
			first += step
		}
		for ms := first; ms <= rng.To.Add(-age).UnixMilli(); ms += step {
			out = append(out, time.UnixMilli(ms).UTC())
		}
	}
	slices.SortFunc(out, time.Time.Compare)
	return slices.CompactFunc(out, time.Time.Equal)
}

// windows tính câu của luật trên từng cửa sổ và gom cảnh báo, khoảng hở vào res. Cửa sổ quá trần số
// dòng thì tính lại cũng quá, nên bỏ riêng nó và đi tiếp: để một cửa sổ ngập log chặn mốc là đưa kẻ
// tấn công công tắc tắt luật. Hết giờ hay hết bộ nhớ thì trả lỗi, vì lúc máy rảnh có thể được.
func (w windowEvaluator) windows(ctx context.Context, r Rule, starts []time.Time, res *Result) error {
	store := query.Store{Scanner: w.events, Aggregator: w.events}
	// Quá trần nhóm thì luật giữ nhóm nhiều sự kiện nhất, khác câu tìm: kẻ tấn công đẻ nhiều tên giả không đẩy được
	// nhóm đang dò mật khẩu ra khỏi kết quả (ADR-0036 mục 3).
	limits := query.DefaultLimits()
	limits.LargestGroups = true
	cut := newTrimmed()
	for _, start := range starts {
		gap := func(reason string) {
			res.Gaps = append(res.Gaps, Gap{RuleID: r.ID, Kind: gapEventWindow, Reason: reason, From: start, To: start.Add(r.Window)})
		}
		t, err := query.Run(ctx, store, r.Plan, query.TimeRange{From: start, To: start.Add(r.Window)}, readable(r, w.sources), limits)
		if limit, ok := errors.AsType[*query.LimitError](err); ok && limit.Limit == query.LimitRows {
			gap(reasonLimit)
			res.Limited = true
			continue
		}
		if err != nil {
			return fmt.Errorf("evaluate window %s: %w", start.Format(time.RFC3339), err)
		}
		if t.Partial {
			gap(reasonTooManyGroups)
		} else if r.WaitsForClose() {
			res.Closed = append(res.Closed, start)
		}
		// Cắt sau từng cửa sổ, nên bộ nhớ giữ không quá trần cộng một cửa sổ.
		res.Firings = append(res.Firings, firings(r, start, t)...)
		if len(res.Firings) > maxAlertsPerRun {
			slices.SortFunc(res.Firings, largestFirst)
			var dropped []alert.Firing
			res.Firings, dropped = keep(res.Firings, maxAlertsPerRun, func(f alert.Firing) [32]byte { return ids.EntityHash(f.Entity) })
			for _, f := range dropped {
				cut.drop(ids.EntityHash(f.Entity), f.WindowStart)
			}
		}
	}
	// Cửa sổ mất lần khớp vì trần thì chưa xét đủ: không biết thực thể nào còn khớp.
	res.Closed = slices.DeleteFunc(res.Closed, func(s time.Time) bool { return cut.windows[s] })
	cut.record(r, res)
	return nil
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
			RuleAuthor: r.Author, RuleReference: r.Reference,
			Entity: entity, Cooldown: r.Cooldown,
			WindowStart: start, WindowEnd: start.Add(r.Window),
			EventCount:     int64(e.Events), //nolint:gosec // G115: số dòng của một cửa sổ
			FirstEventTime: e.First, LastEventTime: e.Last, SourceIDs: e.Sources,
		}
	}
	return out
}
