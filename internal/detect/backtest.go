package detect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/query"
)

// Thử luật trên log của những ngày trước (LLD 09 mục 3.7): trước khi bật, biết luật sẽ ra bao nhiêu cảnh báo mỗi ngày.
// Phần tính cửa sổ, ngoại lệ và quyết định gộp là đúng những hàm jobs chạy; khác duy nhất là ở đây không ghi gì: không
// tín hiệu, không cảnh báo, không tin, không số lần chặn. Nó chạy trong api, như một câu tìm của người bấm.

// Trần của một lần thử (LLD 09 mục 5).
const (
	backtestBudget = 5 * time.Minute
	backtestHeld   = 200_000                // lần khớp (thực thể × cửa sổ) giữ trong bộ nhớ
	backtestBusy   = 500 * time.Millisecond // chờ rồi hỏi lại khi kho đang chạy quá số câu
)

// backtestColumns là các cột của bảng kết quả.
var backtestColumns = []string{"day", "signals", "entities", "suppressed", "alerts"}

// BacktestJob là phần việc của một lần thử, api đặt vào câu tìm loại backtest.
type BacktestJob struct {
	RuleID string `json:"rule_id"`
	Source string `json:"source"` // tệp luật được thử: bản đang lưu hay bản nháp của người bấm
}

// Backtester thử một luật trên dữ liệu cũ. Không giữ trạng thái giữa hai lần chạy nên dùng đồng thời được khi Events và
// Exceptions dùng đồng thời được.
type Backtester struct {
	Events EventStore
	// Exceptions trả các ngoại lệ đang bật lúc at của luật ruleID, cái tạo sớm nhất đứng trước.
	Exceptions func(ctx context.Context, ruleID string, at time.Time) ([]Exception, error)
	Budget     time.Duration // thời gian tối đa của một lần thử
	Held       int           // số lần khớp tối đa giữ lại
	// Tables đọc các bảng tra mang tên names cho luật có "lookup" (LLD 12 mục 3.10.4). nil thì luật như vậy không thử được.
	Tables func(ctx context.Context, names []string) (query.Tables, error)
}

// NewBacktester trả bộ thử đọc sự kiện từ events và ngoại lệ từ db, với trần của LLD 09 mục 5.
func NewBacktester(events EventStore, db DB) Backtester {
	return Backtester{
		Events: events, Budget: backtestBudget, Held: backtestHeld,
		Exceptions: func(ctx context.Context, ruleID string, at time.Time) ([]Exception, error) {
			return readExceptions(ctx, db, activeExceptions, ruleID, at)
		},
	}
}

// testedDay là những gì đã tính của một ngày.
type testedDay struct {
	date                string
	firings             []alert.Firing
	signals, suppressed int
}

// Run thử luật trong job trên các cửa sổ bắt đầu trong r, đọc đúng những nguồn sources cho đọc (qua readable, như jobs),
// và trả một dòng cho mỗi ngày theo loc: số tín hiệu, số thực thể, số tín hiệu bị ngoại lệ đang bật lúc r.To chặn, và số
// cảnh báo sẽ được tạo. r.To là lúc bấm.
//
// Tính ngày mới nhất trước, để khi phải dừng thì còn lại những ngày đáng xem nhất. Hết Budget, giữ quá Held lần khớp hay
// kho chạm trần thì bỏ cả ngày đang dở, trả những ngày đã xong và gắn cờ: số của một ngày tính nửa chừng là số sai. Cảnh
// báo được quyết theo thời gian tăng dần trên phần đã tính, nên phần đó ra đúng như jobs chạy thật bắt đầu từ ngày cũ
// nhất trong nó.
//
// Lỗi: tệp luật không đọc được, *query.SyntaxError khi luật tra một bảng không có hay một cột bảng không có, lỗi của kho
// hay PostgreSQL, *query.LimitError khi chạm trần mà chưa xong ngày nào, và lỗi của ctx khi câu bị huỷ. Có lỗi thì không trả bảng. Chặn tới khi xong.
func (b Backtester) Run(ctx context.Context, job []byte, r query.TimeRange, sources query.Sources, loc *time.Location) (query.Table, error) {
	rule, err := jobRule(job)
	if err != nil {
		return query.Table{}, err
	}
	// Gắn một lần cho cả lần thử: mọi cửa sổ xét cùng một bản của mỗi bảng.
	if names := rule.Plan.TableNames(); len(names) > 0 {
		if b.Tables == nil {
			return query.Table{}, errors.New("cannot test a rule that uses lookup here: this process reads no lookup tables")
		}
		tables, err := b.Tables(ctx, names)
		if err != nil {
			return query.Table{}, fmt.Errorf("read lookup tables: %w", err)
		}
		if rule.Plan, err = rule.Plan.Bind(tables); err != nil {
			return query.Table{}, err
		}
	}
	exceptions, err := b.Exceptions(ctx, rule.ID, r.To)
	if err != nil {
		return query.Table{}, err
	}
	rule.except, _ = compileExceptions(rule, exceptions) // cái không hợp bản đang thử thì không chặn gì, như jobs

	bounded, cancel := context.WithTimeout(ctx, b.Budget)
	defer cancel()
	var (
		done  []testedDay // mới nhất trước
		flags []string
		held  int
	)
	// cut đánh dấu bảng "chưa đủ" vì trần flag, mỗi cờ một lần.
	cut := func(flag string) {
		if !slices.Contains(flags, flag) {
			flags = append(flags, flag)
		}
	}
	starts, err := b.starts(bounded, rule, r)
	switch {
	case ctx.Err() != nil:
		return query.Table{}, ctx.Err()
	case bounded.Err() != nil:
		cut(query.FlagBacktestTime)
		return backtestTable(done, flags, loc), nil
	case err != nil:
		return query.Table{}, err
	}

	w := windowEvaluator{events: b.Events, sources: sources}
	first := midnight(r.From, loc)
days:
	for day := midnight(r.To.Add(-time.Millisecond), loc); !day.Before(first); day = day.AddDate(0, 0, -1) {
		today := testedDay{date: day.Format(time.DateOnly)}
		limited := false
		// Cửa sổ của ngày này là đuôi còn lại của starts.
		i, _ := slices.BinarySearchFunc(starts, day, time.Time.Compare)
		for _, start := range starts[i:] {
			got, err := w.one(bounded, rule, start)
			_, atLimit := errors.AsType[*query.LimitError](err)
			switch {
			case ctx.Err() != nil:
				return query.Table{}, ctx.Err()
			case bounded.Err() != nil:
				cut(query.FlagBacktestTime)
				break days
			case atLimit && len(done) > 0:
				cut(query.FlagBacktestCap)
				break days
			case err != nil:
				return query.Table{}, err
			}
			today.add(rule, got)
			limited = limited || len(got.Gaps) > 0
			if held+len(today.firings) > b.Held {
				cut(query.FlagBacktestCap)
				break days
			}
		}
		starts = starts[:i]
		held += len(today.firings)
		done = append(done, today)
		if limited {
			cut(query.FlagBacktestLimit)
		}
	}
	return backtestTable(done, flags, loc), nil
}

// jobRule đọc luật của một lần thử. Không chạy tests của tệp: api đã kiểm chúng lúc nhận.
func jobRule(job []byte) (Rule, error) {
	var j BacktestJob
	if err := json.Unmarshal(job, &j); err != nil {
		return Rule{}, fmt.Errorf("read the backtest job: %w", err)
	}
	r, err := parse(j.RuleID+".yaml", []byte(j.Source), false)
	if err == nil && r.ID != j.RuleID {
		err = errors.New("the source names another rule")
	}
	if err != nil {
		return Rule{}, fmt.Errorf("read the rule to test: %w", err)
	}
	return r, nil
}

// starts trả đầu mọi cửa sổ phải tính trong in, xếp tăng dần: cửa sổ chứa ít nhất một sự kiện khớp bộ lọc, bắt đầu trong
// khoảng, và với luật "ít hơn N" thì đã đóng và chờ đủ lúc in.To. Hỏi kho một câu cho cả khoảng.
//
// Không dùng touched: nó còn đi tìm sự kiện quá cũ để ghi khoảng hở, một câu đọc cả lịch sử mà lần thử không cần.
func (b Backtester) starts(ctx context.Context, r Rule, in query.TimeRange) ([]time.Time, error) {
	// Sự kiện nhận lúc nào cũng được, miễn trước lúc bấm; cộng chênh đồng hồ giữa api và kho.
	ingest := query.TimeRange{From: time.Unix(0, 0), To: in.To.Add(maxClockSkew)}
	steps, err := b.Events.TouchedWindows(ctx, r.Plan.Filter, ingest, in.From, r.step())
	if err != nil {
		return nil, fmt.Errorf("find windows to test: %w", err)
	}
	return slices.DeleteFunc(covering(r, steps), func(start time.Time) bool {
		return start.Before(in.From) || !start.Before(in.To) || r.WaitsForClose() && start.Add(r.Window+r.Wait).After(in.To)
	}), nil
}

// one tính đúng một cửa sổ bằng hàm mà jobs dùng, hỏi lại khi kho đang chạy quá số câu. Trần một lần chạy của jobs nhờ
// vậy áp cho từng cửa sổ. Lỗi thì Result rỗng. Chặn tới khi xong hay ctx bị huỷ.
func (w windowEvaluator) one(ctx context.Context, r Rule, start time.Time) (Result, error) {
	compute := w.windows
	if r.Instant() {
		compute = w.matched
	}
	for {
		var got Result
		err := compute(ctx, r, []time.Time{start}, &got)
		if err == nil {
			return got, nil
		}
		if !errors.Is(err, query.ErrBusy) {
			return Result{}, err
		}
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(backtestBusy):
		}
	}
}

// add cộng kết quả của một cửa sổ vào ngày. Luật có stats: mỗi lần khớp là một tín hiệu, và ngoại lệ xét ở đây như jobs
// xét trước khi ghi tín hiệu. Luật khớp từng sự kiện: tín hiệu là từng sự kiện, ngoại lệ đã xét lúc đọc kho.
func (d *testedDay) add(r Rule, got Result) {
	d.firings = append(d.firings, got.Firings...)
	if r.Instant() {
		d.signals += len(got.Matches)
		for _, m := range got.Matches {
			if m.Exception != uuid.Nil {
				d.suppressed++
			}
		}
		return
	}
	suppress(r, r.except, got.Firings)
	copy(d.firings[len(d.firings)-len(got.Firings):], got.Firings)
	d.signals += len(got.Firings)
	for _, f := range got.Firings {
		if f.Exception != uuid.Nil {
			d.suppressed++
		}
	}
}

// midnight trả 0 giờ của ngày chứa t theo loc.
func midnight(t time.Time, loc *time.Location) time.Time {
	y, m, day := t.In(loc).Date()
	return time.Date(y, m, day, 0, 0, 0, 0, loc)
}

// backtestTable dựng bảng kết quả từ các ngày đã tính (mới nhất trước): một dòng mỗi ngày, cũ trước.
func backtestTable(done []testedDay, flags []string, loc *time.Location) query.Table {
	var all []alert.Firing
	for _, d := range done {
		all = append(all, d.firings...)
	}
	alerts := newAlerts(all, loc)
	rows := make([][]string, 0, len(done))
	for _, d := range slices.Backward(done) {
		entities := map[[32]byte]bool{}
		for _, f := range d.firings {
			entities[ids.EntityHash(f.Entity)] = true
		}
		rows = append(rows, []string{
			d.date, strconv.Itoa(d.signals), strconv.Itoa(len(entities)), strconv.Itoa(d.suppressed), strconv.Itoa(alerts[d.date]),
		})
	}
	return query.Table{Columns: slices.Clone(backtestColumns), Rows: rows, Partial: len(flags) > 0, Flags: flags}
}

// newAlerts chạy hàm quyết định của jobs (alert.Decide) trên mọi lần khớp, theo thời gian tăng dần, và đếm số cảnh báo
// mới theo ngày của cửa sổ tạo ra nó. Lần khớp bị ngoại lệ chặn không thành cảnh báo. Sắp lại firings tại chỗ. Không ai
// đóng những cảnh báo giả định này, nên chúng chỉ gộp theo thời gian nguội.
func newAlerts(firings []alert.Firing, loc *time.Location) map[string]int {
	alert.SortByWindow(firings)
	// Cảnh báo còn nhận thêm được, theo thực thể: chỉ cùng thực thể mới gộp, nên không phải xét mọi cảnh báo.
	open := map[[32]byte][]alert.Candidate{}
	out := map[string]int{}
	for _, f := range firings {
		if f.Exception != uuid.Nil {
			continue
		}
		hash := ids.EntityHash(f.Entity)
		// Các lần khớp đi theo đầu cửa sổ, nên cảnh báo đã hết nguội không nhận thêm được nữa.
		live := slices.DeleteFunc(open[hash], func(c alert.Candidate) bool { return !c.QuietUntil.After(f.WindowStart) })
		own := ids.NewAlertID(uuid.Nil, f.RuleID, f.Entity, f.WindowStart).String()
		if alert.Decide(f, own, live) < 0 {
			live = append(live, alert.NewCandidate(own, f))
			out[f.WindowStart.In(loc).Format(time.DateOnly)]++
		}
		open[hash] = live
	}
	return out
}
