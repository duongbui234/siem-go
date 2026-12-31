package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là việc first-seen (ADR-0061, LLD 14 mục 3.2): mỗi phút gom phần sự kiện mới vào kho thành bảng "lần đầu thấy"
// của tên miền, IP đích, băm tệp và cặp người dùng với địa chỉ, rồi gom bù về quá khứ. Mốc nằm ở siem.seen_state; luật
// định kỳ tra bảng này không xét quá mốc, nên kết quả của luật không phụ thuộc việc gom nhanh hay chậm.
//
// Mọi lần ghi đều ghi lại được mà không đổi kết quả (bảng giữ min và max theo khoá, INV-08), nên chết ở đâu cũng chỉ cần
// gom lại đúng lát đó. Gói không import kho: SeenStore là cổng mà app nối vào storage.

// FirstSeenJobName là tên việc "lần đầu thấy" trong job_state.
const FirstSeenJobName = "first-seen"

const (
	seenEvery = time.Minute
	// seenOverlap: kho đóng dấu ingest_time lúc INSERT bắt đầu còn dòng hiện ra lúc INSERT xong, nên mỗi lượt gom lại
	// hai phút trước mốc. Gom trùng không đổi gì.
	seenOverlap = 2 * time.Minute
	// seenStep là quãng mới dài nhất một lượt gom: tụt xa hơn thì chạy tiếp ngay, mỗi lượt một quãng.
	seenStep = 10 * time.Minute
	// seenFloor là lát hẹp nhất còn được chia đôi.
	seenFloor = 10 * time.Second
	// seenSliceTimeout là hạn của một câu gom. Quá hạn thì lát quá to và được chia đôi.
	seenSliceTimeout = time.Minute
	// seenBackfillStep là độ rộng một lát gom bù.
	seenBackfillStep = time.Hour
	// seenBackfillBudget là thời gian một lượt dành cho gom bù: nửa chu kỳ, để gom bù không giữ kho bận liên tục.
	seenBackfillBudget = 30 * time.Second
	// seenBackfillMax là quãng lịch sử dài nhất được gom bù (G3B-8).
	seenBackfillMax = 90 * 24 * time.Hour
	// seenSliceKeys là số khoá tối đa mỗi loại một lần ghi; ghi đủ số này là có thể đã cắt, và lát được chia đôi.
	seenSliceKeys = 200_000
	// seenMaxKeys là trần số dòng mỗi loại của bảng (T-91).
	seenMaxKeys = 100_000_000
	// seenCountEvery là khoảng giữa hai lần đếm dòng theo loại.
	seenCountEvery = time.Hour
	// seenStalledAfter: mốc gom đứng lâu hơn thế thì mở mục báo (LLD 14 mục 3.2).
	seenStalledAfter = 15 * time.Minute

	// seenFullIssue và seenStalledIssue là khoá của hai sự cố.
	seenFullIssue    = "first-seen-full"
	seenStalledIssue = "first-seen-stalled"
)

const (
	seenRead = `SELECT started_at, live_mark, backfill_before, backfill_done FROM siem.seen_state`
	// seenReset mở một lần gom từ đầu: lần đầu tiên, hay khi bảng ở ClickHouse đã mất.
	seenReset = `INSERT INTO siem.seen_state AS s (started_at, live_mark, backfill_before) VALUES ($1, $1, $1)
ON CONFLICT (only_row) DO UPDATE SET started_at = $1, live_mark = $1, backfill_before = $1, backfill_done = false`
	seenAdvance  = `UPDATE siem.seen_state SET live_mark = $1`
	seenBackfill = `UPDATE siem.seen_state SET backfill_before = $1, backfill_done = $2`
	seenStalled  = `SELECT live_mark FROM siem.seen_state WHERE live_mark < now() - $1::interval`
)

// GatheredUpTo trả hàm đọc giờ vào kho mà việc gom đã đi tới (live_mark của siem.seen_state), cho WithGatheredUpTo. Hàm trả
// giờ zero khi việc gom chưa chạy lần nào; gọi đồng thời được, và chặn tới khi PostgreSQL trả lời hay ctx bị huỷ.
func GatheredUpTo(db DB) func(context.Context) (time.Time, error) {
	return func(ctx context.Context) (time.Time, error) {
		var at time.Time
		err := db.QueryRow(ctx, "SELECT live_mark FROM siem.seen_state").Scan(&at)
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, nil
		}
		if err != nil {
			return time.Time{}, fmt.Errorf("read how far the first-seen history goes: %w", err)
		}
		return at.UTC(), nil
	}
}

// SeenStore là bảng first_seen nhìn từ việc gom; storage.SeenTable cài nó. Mọi lời gọi chặn tới khi kho trả lời hay ctx
// huỷ. Lỗi của một câu chạm trần thời gian hay bộ nhớ của kho là *query.LimitError.
type SeenStore interface {
	// Status trả giờ của kho và việc bảng còn dòng mốc bắt đầu gom hay không.
	Status(ctx context.Context) (now time.Time, marked bool, err error)
	// Oldest trả giờ nhận sớm nhất của sự kiện đang giữ; ok = false khi chưa có sự kiện.
	Oldest(ctx context.Context) (oldest time.Time, ok bool, err error)
	// GatherKeys ghi khoá của các loại slice.Kinds trong lát và trả số dòng đã ghi.
	GatherKeys(ctx context.Context, slice query.SeenSlice) (written uint64, err error)
	// GatherSince ghi chỗ lịch sử của từng loại có khoá trong lát bắt đầu.
	GatherSince(ctx context.Context, slice query.SeenSlice) error
	// Start ghi dòng mốc bắt đầu gom; chỉ gọi khi gom từ đầu.
	Start(ctx context.Context, at time.Time) error
	// Mark ghi các dòng mốc khi bảng còn dòng bắt đầu gom; bảng đã mất thì không ghi gì.
	Mark(ctx context.Context, marks []query.SeenMark) error
	// Counts trả số dòng của từng loại.
	Counts(ctx context.Context) (map[query.SeenKind]uint64, error)
}

// FirstSeenConfig là thứ việc first-seen cần. DB, Store, Metrics và Log bắt buộc.
type FirstSeenConfig struct {
	DB      lease.DB // role siem_app
	Store   SeenStore
	Metrics prometheus.Registerer
	Log     *slog.Logger
	// SliceKeys và MaxKeys: 0 là trần của sản phẩm; test đặt nhỏ.
	SliceKeys int
	MaxKeys   uint64
}

// FirstSeenReport là báo cáo của một lượt tốt, ghi vào job_state.detail: tiến độ cho trang sức khoẻ, số đo, và số khoá
// đã đếm cho lượt sau. Không mang khoá, địa chỉ, tên miền hay tên người dùng nào.
type FirstSeenReport struct {
	Mark           time.Time         `json:"mark"`            // đã gom mọi sự kiện vào kho trước giờ này
	Started        time.Time         `json:"started"`         // lúc bắt đầu gom
	BackfillBefore time.Time         `json:"backfill_before"` // gom bù đã xong sự kiện nhận từ giờ này tới Started
	BackfillDone   bool              `json:"backfill_done,omitempty"`
	Keys           map[string]uint64 `json:"keys,omitempty"` // số dòng theo loại, đếm mỗi giờ
	CountedAt      time.Time         `json:"counted_at,omitzero"`
	Full           []string          `json:"full,omitempty"` // loại đang đầy, không được ghi khoá mới
}

// seenState là dòng duy nhất của siem.seen_state.
type seenState struct {
	started, live, backfillBefore time.Time
	done                          bool
}

// FirstSeen là việc first-seen của một tiến trình jobs. Tạo bằng NewFirstSeen. Run được gọi tuần tự từ một goroutine
// (vòng việc nền); số đo an toàn khi đọc đồng thời.
type FirstSeen struct {
	db        lease.DB
	store     SeenStore
	log       *slog.Logger
	sliceKeys int
	maxKeys   uint64

	runs      *prometheus.CounterVec
	truncated prometheus.Counter
	lag       prometheus.Gauge
	keys      *prometheus.GaugeVec
	backfill  prometheus.Gauge
}

// NewFirstSeen dựng việc first-seen và đăng ký số đo của nó; chưa đụng tới kho nào. Lỗi khi không đăng ký được.
func NewFirstSeen(cfg FirstSeenConfig) (*FirstSeen, error) {
	f := &FirstSeen{
		db: cfg.DB, store: cfg.Store, log: cfg.Log.With(logging.KeyJob, FirstSeenJobName),
		sliceKeys: cfg.SliceKeys, maxKeys: cfg.MaxKeys,
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "siem_first_seen_runs_total",
			Help: "Runs of the first-seen job by this process, by outcome.",
		}, []string{"outcome"}),
		truncated: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "siem_first_seen_truncated_total",
			Help: "Time slices too dense to gather completely even at the smallest width; some keys were left out.",
		}),
		lag: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_first_seen_lag_seconds",
			Help: "Seconds since the point up to which ingested events have been gathered into the first-seen table.",
		}),
		keys: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "siem_first_seen_keys",
			Help: "Rows of the first-seen table per kind, counted hourly.",
		}, []string{"kind"}),
		backfill: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "siem_first_seen_backfill_days",
			Help: "Days of history before the first run that have been gathered into the first-seen table.",
		}),
	}
	if f.sliceKeys == 0 {
		f.sliceKeys = seenSliceKeys
	}
	if f.maxKeys == 0 {
		f.maxKeys = seenMaxKeys
	}
	var errs []error
	for _, c := range []prometheus.Collector{f.runs, f.truncated, f.lag, f.keys, f.backfill} {
		errs = append(errs, cfg.Metrics.Register(c))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("register first-seen metrics: %w", err)
	}
	return f, nil
}

// Job bọc Run thành việc nền, mỗi phút một lượt. Số đo tiến độ xuất ở mọi bản jobs, đọc từ báo cáo đang lưu, nên bản
// không giữ quyền cũng nói đúng.
func (f *FirstSeen) Job() lease.Job {
	return lease.Job{
		Name: FirstSeenJobName, Period: seenEvery, Retry: seenEvery,
		Run:     func(ctx context.Context, h *lease.Held) (lease.Outcome, error) { return f.Run(ctx, h.Tx) },
		Observe: f.observe,
	}
}

// observe đưa báo cáo đang lưu thành số đo. Độ trễ tính bằng đồng hồ của máy này so với mốc theo giờ kho: lệch đồng hồ
// vài giây không đáng kể so với một việc chạy mỗi phút.
func (f *FirstSeen) observe(s lease.Status) {
	report, ok := lease.ReportOf[FirstSeenReport](s)
	if !ok {
		return
	}
	f.lag.Set(max(0, time.Since(report.Mark).Seconds()))
	f.backfill.Set(report.Started.Sub(report.BackfillBefore).Hours() / 24)
	for kind, n := range report.Keys {
		f.keys.WithLabelValues(kind).Set(float64(n))
	}
}

// Run làm một lượt: gom phần mới vào kho tới tối đa mười phút sau mốc, rồi khi đã đuổi kịp thì gom bù về quá khứ trong
// nửa phút. commit ghi PostgreSQL trong một giao dịch có canh quyền (INV-14). Kết quả đặt Again khi còn tụt sau giờ kho.
// Lỗi là hạ tầng: mốc không qua lát chưa xong, lượt sau làm lại đúng lát đó. Chặn tới khi xong hay ctx huỷ.
func (f *FirstSeen) Run(ctx context.Context, commit Commit) (lease.Outcome, error) {
	out, err := f.run(ctx, commit)
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	f.runs.WithLabelValues(outcome).Inc()
	return out, err
}

// run là phần việc của Run.
func (f *FirstSeen) run(ctx context.Context, commit Commit) (lease.Outcome, error) {
	var none lease.Outcome
	st, have, err := f.state(ctx)
	if err != nil {
		return none, err
	}
	now, marked, err := f.store.Status(ctx)
	if err != nil {
		return none, err
	}
	if !have || !marked {
		if st, err = f.restart(ctx, commit, now, have); err != nil {
			return none, err
		}
	}
	report, err := f.previous(ctx)
	if err != nil {
		return none, err
	}
	if report.CountedAt.IsZero() || now.Sub(report.CountedAt) >= seenCountEvery || !marked {
		if err := f.count(ctx, now, &report); err != nil {
			return none, err
		}
	}
	// Loại đầy tính lại mỗi lượt từ số đã đếm, để báo cáo và lát gom luôn khớp nhau.
	report.Full = nil
	var kinds []query.SeenKind
	for _, k := range query.SeenKinds() {
		if report.Keys[k.String()] > f.maxKeys {
			report.Full = append(report.Full, k.String())
			continue
		}
		kinds = append(kinds, k)
	}

	// Gom phần mới. Giờ kho bị chỉnh lùi thì upper không qua mốc: giữ mốc, chờ giờ đuổi kịp.
	upper := st.live.Add(seenStep)
	if upper.After(now) {
		upper = now
	}
	if upper.After(st.live) {
		slice := query.SeenSlice{Range: query.TimeRange{From: st.live.Add(-seenOverlap), To: upper}, Kinds: kinds, Limit: f.sliceKeys}
		if err := f.gather(ctx, slice); err != nil {
			return none, err
		}
		if err := f.advance(ctx, commit, seenAdvance, upper); err != nil {
			return none, err
		}
		st.live = upper
	}
	caughtUp := !st.live.Before(now)
	if caughtUp && !st.done {
		if err := f.backfillSome(ctx, commit, &st, kinds); err != nil {
			return none, err
		}
	}

	marks := []query.SeenMark{{Kind: query.SeenMarkSince, Key: query.SeenInit, First: st.started, Last: now}}
	if st.done {
		// Bảng giữ First sớm nhất, nên ghi lại mỗi lượt không dời lúc gom bù xong, mà giữ dòng không bị TTL bỏ.
		marks = append(marks, query.SeenMark{Kind: query.SeenMarkSince, Key: query.SeenReady, First: now, Last: now})
	}
	for _, kind := range report.Full {
		marks = append(marks, query.SeenMark{Kind: query.SeenMarkGap, Key: kind, First: now, Last: now})
	}
	if err := f.store.Mark(ctx, marks); err != nil {
		return none, err
	}

	report.Mark, report.Started, report.BackfillBefore, report.BackfillDone = st.live, st.started, st.backfillBefore, st.done
	out := lease.Outcome{Report: report, Again: !caughtUp}
	if len(report.Full) > 0 {
		out.Problems = []lease.Problem{{Key: seenFullIssue, Text: fmt.Sprintf(
			"Bảng lần đầu thấy đã đầy ở loại %s (quá %d khoá): giá trị mới của loại đó không được ghi, nên lookup first_seen_* "+
				"trả \"chưa biết\" cho sự kiện nhận trong quãng này. Thường do một nguồn gửi giá trị đổi liên tục; xem nguồn có "+
				"số sự kiện tăng bất thường.", strings.Join(report.Full, ", "), f.maxKeys)}}
	}
	return out, nil
}

// state đọc mốc; have = false khi chưa từng gom.
func (f *FirstSeen) state(ctx context.Context) (st seenState, have bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	err = f.db.QueryRow(ctx, seenRead).Scan(&st.started, &st.live, &st.backfillBefore, &st.done)
	if errors.Is(err, pgx.ErrNoRows) {
		return seenState{}, false, nil
	}
	if err != nil {
		return seenState{}, false, fmt.Errorf("read the first-seen marks: %w", err)
	}
	st.started, st.live, st.backfillBefore = st.started.UTC(), st.live.UTC(), st.backfillBefore.UTC()
	return st, true, nil
}

// restart đặt mọi mốc về now, lần đầu chạy hay khi bảng ở ClickHouse đã mất (have = true). PostgreSQL ghi trước rồi mới
// tới dòng _since/_init: chết giữa hai lần thì lượt sau thấy bảng chưa có mốc và đặt lại, còn thứ tự ngược sẽ để lại mốc
// cũ cạnh một bảng rỗng đã có mốc, và phần lịch sử đã mất không bao giờ được gom lại.
func (f *FirstSeen) restart(ctx context.Context, commit Commit, now time.Time, have bool) (seenState, error) {
	if have {
		f.log.WarnContext(ctx, "the first-seen table has lost its start mark, gathering the history again")
	}
	if err := f.advance(ctx, commit, seenReset, now); err != nil {
		return seenState{}, err
	}
	if err := f.store.Start(ctx, now); err != nil {
		return seenState{}, err
	}
	return seenState{started: now, live: now, backfillBefore: now}, nil
}

// advance chạy một câu ghi mốc trong giao dịch có canh quyền.
func (f *FirstSeen) advance(ctx context.Context, commit Commit, sql string, args ...any) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	err := commit(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	})
	if err != nil {
		return fmt.Errorf("move the first-seen mark: %w", err)
	}
	return nil
}

// previous trả báo cáo của lượt tốt cuối, rỗng khi chưa có.
func (f *FirstSeen) previous(ctx context.Context) (FirstSeenReport, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	status, err := lease.ReadStatus(ctx, f.db, FirstSeenJobName)
	if errors.Is(err, lease.ErrUnknownJob) { // chỉ xảy ra khi Run được gọi ngoài vòng việc nền
		return FirstSeenReport{}, nil
	}
	if err != nil {
		return FirstSeenReport{}, fmt.Errorf("read the previous first-seen report: %w", err)
	}
	report, _ := lease.ReportOf[FirstSeenReport](status)
	return report, nil
}

// count đếm dòng theo loại vào báo cáo.
func (f *FirstSeen) count(ctx context.Context, now time.Time, report *FirstSeenReport) error {
	counts, err := f.store.Counts(ctx)
	if err != nil {
		return err
	}
	report.Keys, report.CountedAt = map[string]uint64{}, now
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		report.Keys[k.String()] = counts[k]
	}
	return nil
}

// backfillSome gom bù các lát theo giờ nhận, từ mới về cũ, cho tới khi hết lịch sử hay hết phần thời gian của lượt. Đáy
// là giờ nhận sớm nhất đang giữ, nhưng không quá 90 ngày trước lúc bắt đầu gom.
func (f *FirstSeen) backfillSome(ctx context.Context, commit Commit, st *seenState, kinds []query.SeenKind) error {
	oldest, ok, err := f.store.Oldest(ctx)
	if err != nil {
		return err
	}
	stop := st.started.Add(-seenBackfillMax)
	switch {
	case !ok:
		stop = st.backfillBefore
	case oldest.After(stop):
		stop = oldest
	}
	deadline := time.Now().Add(seenBackfillBudget)
	for st.backfillBefore.After(stop) && time.Now().Before(deadline) {
		lower := st.backfillBefore.Add(-seenBackfillStep)
		if lower.Before(stop) {
			lower = stop
		}
		slice := query.SeenSlice{
			Range: query.TimeRange{From: lower, To: st.backfillBefore}, ByReceived: true, Kinds: kinds, Limit: f.sliceKeys,
		}
		if err := f.gather(ctx, slice); err != nil {
			return err
		}
		if err := f.advance(ctx, commit, seenBackfill, lower, false); err != nil {
			return err
		}
		st.backfillBefore = lower
	}
	if !st.backfillBefore.After(stop) {
		if err := f.advance(ctx, commit, seenBackfill, st.backfillBefore, true); err != nil {
			return err
		}
		st.done = true
		f.log.InfoContext(ctx, "first-seen history gathered")
	}
	return nil
}

// gather gom một lát: khoá trước, mốc _since sau. Lát quá to (câu hết giờ hay hết nhớ, hay ghi từ Limit dòng trở lên nên
// có thể đã cắt) thì chia đôi và gom lại hai nửa, tới sàn seenFloor. Ở sàn mà vẫn đạt trần thì nhận phần đã cắt và đếm;
// ở sàn mà vẫn hết giờ hay hết nhớ thì trả lỗi, mốc đứng yên và mục báo gom đứng sẽ mở.
func (f *FirstSeen) gather(ctx context.Context, slice query.SeenSlice) error {
	bounded, cancel := context.WithTimeout(ctx, seenSliceTimeout)
	written, err := f.store.GatherKeys(bounded, slice)
	timedOut := errors.Is(bounded.Err(), context.DeadlineExceeded)
	cancel()
	width := slice.Range.To.Sub(slice.Range.From)
	_, limited := errors.AsType[*query.LimitError](err)
	split := false
	switch {
	case ctx.Err() != nil:
		return fmt.Errorf("gather first-seen keys: %w", ctx.Err())
	case err != nil:
		if (!timedOut && !limited) || width <= seenFloor {
			return err
		}
		split = true
	case written >= uint64(slice.Limit): //nolint:gosec // G115: Limit dương
		if width <= seenFloor {
			f.truncated.Inc()
			break
		}
		split = true
	}
	if split {
		first, second := slice, slice
		middle := slice.Range.From.Add(width / 2).Truncate(time.Millisecond)
		first.Range.To, second.Range.From = middle, middle
		if err := f.gather(ctx, first); err != nil {
			return err
		}
		return f.gather(ctx, second)
	}
	bounded, cancel = context.WithTimeout(ctx, seenSliceTimeout)
	defer cancel()
	return f.store.GatherSince(bounded, slice)
}

// seenProblems trả sự cố "việc gom đứng" khi mốc gom cũ hơn seenStalledAfter. Việc rule-check gọi nó chứ không phải việc
// first-seen: khi chính việc gom lỗi liên tục thì nó không ghi được sự cố nào, còn câu này chỉ cần PostgreSQL.
func seenProblems(ctx context.Context, db lease.DB) ([]lease.Problem, error) {
	var live time.Time
	err := db.QueryRow(ctx, seenStalled, seenStalledAfter).Scan(&live)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the first-seen mark: %w", err)
	}
	return []lease.Problem{{Key: seenStalledIssue, Urgent: true, Text: fmt.Sprintf(
		"việc first-seen mới gom tới %s, đã đứng quá %s: luật dùng lookup first_seen_* đang chờ nó, và câu tìm thấy lịch sử cũ. "+
			"Xem log của target jobs", live.UTC().Format(time.RFC3339), seenStalledAfter)}}, nil
}
