package detect

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là việc dò lùi (ADR-0062, LLD 14 mục 3.6). Luật tức thời chỉ thấy sự kiện lúc nó tới, với danh sách xấu lúc
// đó. Khi danh sách có mục mới, việc này chạy lại đúng những luật tra danh sách ấy trên 30 ngày sự kiện đã lưu và mở
// cảnh báo "phát hiện muộn" cho phần bản mới thêm vào: khớp bản đang dò mà không khớp bản đã dò.
//
// Một lượt dò của một bảng chia thành bước, mỗi bước là một luật trong một ngày (theo giờ sự kiện), mới nhất trước. Số
// bước đã xong nằm ở siem.retro_state và tăng trong CÙNG giao dịch ghi dấu tín hiệu và cảnh báo của bước. Vì thế chết ở
// đâu cũng chỉ làm lại đúng một bước, mà làm lại thì ra đúng những mã tín hiệu và khoá cảnh báo cũ (INV-05).
//
// Thứ tự trong một bước giống mọi đường phát hiện: tín hiệu vào Kafka trước, PostgreSQL sau.

// RetroJobName là tên việc dò lùi trong job_state.
const RetroJobName = "retro-match"

// RetroDays là số ngày sự kiện một lượt dò nhìn lại.
const RetroDays = 30

const (
	retroEvery = time.Minute
	// retroWait là khoảng chờ từ lúc thấy bản mới: matcher đã đọc bản đó, nên sự kiện tới sau mốc này là phần của đường
	// khớp thường, và người vận hành còn kịp đổi luật sang chế độ cảnh báo trước khi cảnh báo muộn được quyết.
	retroWait = 10 * time.Minute
	// retroBudget là thời gian một lượt của việc nền làm trước khi trả quyền (Again), để việc nền không giữ mãi một
	// quyền và số đo tiến độ cập nhật đều.
	retroBudget = 50 * time.Second
	// retroSignals là số sự kiện được ghi thành tín hiệu cho một cảnh báo muộn; số đếm của cảnh báo vẫn là tổng.
	retroSignals = 100
	// retroChunk là số sự kiện khớp hỏi siem.rule_signals trong một câu.
	retroChunk = 5000
	// retroBatch là số tín hiệu một lần ghi vào Kafka, mỗi lần một hạn riêng.
	retroBatch = 2000
	// retroStrikes: một bước chạm trần thời gian hay bộ nhớ của kho từng ấy lần liền thì bị bỏ, thành một khoảng hở.
	// Không bỏ thì một ngày quá lớn chặn mọi ngày, mọi luật và mọi bản danh sách sau nó.
	retroStrikes = 3
)

// ListVersion là một bảng danh sách tải cùng bản đang chạy của nó.
type ListVersion struct {
	Table   string
	Version int64
	Created time.Time // lúc bản này được tạo: khoá cửa sổ của mọi cảnh báo muộn do nó
	// Sources, Added là tên hai cột của bảng mà dòng khớp được chép theo tín hiệu (ADR-0056); rỗng thì không chép.
	Sources, Added string
}

// RetroLists là nơi dò lùi đọc bảng tra. detect không import internal/lookup; app cài interface này trên nó.
type RetroLists interface {
	// Lists trả bản đang chạy của mọi bảng danh sách tải đã có bản.
	Lists(ctx context.Context) ([]ListVersion, error)
	// At trả bảng name ở đúng bản version, kể cả bản đã bị thay; 0 là bảng rỗng cùng cột.
	At(ctx context.Context, name string, version int64) (query.LookupTable, error)
	// Current trả bản đang chạy của các bảng names, cho những lệnh lookup khác của cùng một luật.
	Current(ctx context.Context, names []string) (query.Tables, error)
}

// Commit chạy f trong một giao dịch PostgreSQL và ghi nhận nó khi f trả nil. jobs đưa vào lease.Held.Tx, để bản đã mất
// quyền không ghi được gì (INV-14).
type Commit func(ctx context.Context, f func(pgx.Tx) error) error

// RetroReport là tiến độ của việc dò lùi, ghi vào job_state.detail cho trang sức khoẻ. Không mang khoá, địa chỉ, tên
// người dùng hay câu truy vấn nào.
type RetroReport struct {
	Lists []RetroProgress `json:"lists,omitempty"`
}

// Lý do một lượt dò đang đứng.
const (
	RetroWaitVersion = "version" // chờ matcher dùng bản mới
	RetroWaitRule    = "rule"    // chưa luật nào đang bật tra bảng này
	RetroWaitLane    = "lane"    // đang nhường luật theo lịch bị trễ
)

// RetroProgress là tiến độ của một bảng đang có lượt dò.
type RetroProgress struct {
	Table   string `json:"table"`
	Version int64  `json:"version"`           // bản đang dò
	Steps   int    `json:"steps,omitempty"`   // bước đã xong
	Rules   int    `json:"rules,omitempty"`   // số luật của lượt; 0 khi lượt chưa bắt đầu
	Waiting string `json:"waiting,omitempty"` // một hằng RetroWait…, rỗng khi đang chạy
}

// Pending trả số bước còn lại của lượt.
func (p RetroProgress) Pending() int { return p.Rules*RetroDays - p.Steps }

// At trả luật và ngày đang dò, đánh số từ 1; false khi lượt chưa bắt đầu hay đã hết bước.
func (p RetroProgress) At() (rule, day int, ok bool) {
	if p.Rules == 0 || p.Pending() <= 0 {
		return 0, 0, false
	}
	return p.Steps/RetroDays + 1, p.Steps%RetroDays + 1, true
}

// retroState là một dòng siem.retro_state.
type retroState struct {
	table    string
	scanned  int64
	target   int64 // 0: không có lượt nào dở
	readyAt  time.Time
	from     time.Time // lúc bản đích được tạo
	rangeEnd time.Time // zero: lượt chưa bắt đầu
	rules    []string
	steps    int
}

const (
	retroAdd  = `INSERT INTO siem.retro_state (table_name) VALUES ($1) ON CONFLICT (table_name) DO NOTHING`
	retroRead = `SELECT scanned_version, coalesce(target_version, 0), target_ready_at, target_from, range_end, rule_ids, steps_done, now()
FROM siem.retro_state WHERE table_name = $1`
	// Đặt đích khi chưa có lượt nào, hay thay đích của một lượt chưa bắt đầu (chưa có luật để dò) bằng bản mới hơn: dò
	// bản cũ với khoảng giờ cũ sau đó là bỏ qua cả quãng ở giữa.
	retroTarget = `UPDATE siem.retro_state SET target_version = $2, target_ready_at = now(), target_from = $3
WHERE table_name = $1 AND scanned_version < $2 AND (target_version IS NULL OR range_end IS NULL AND target_version < $2)`
	retroBegin = `UPDATE siem.retro_state SET range_end = target_ready_at + $3::interval, rule_ids = $2, steps_done = 0, alerts = 0, events = 0
WHERE table_name = $1 AND target_version IS NOT NULL AND range_end IS NULL`
	retroLock    = `SELECT steps_done, coalesce(target_version, 0) FROM siem.retro_state WHERE table_name = $1 FOR UPDATE`
	retroAdvance = `UPDATE siem.retro_state SET steps_done = steps_done + 1, alerts = alerts + $2, events = events + $3 WHERE table_name = $1`
	retroFinish  = `UPDATE siem.retro_state SET scanned_version = target_version, target_version = NULL, target_ready_at = NULL,
    target_from = NULL, range_end = NULL, rule_ids = '{}', steps_done = 0, finished_at = now()
WHERE table_name = $1 AND target_version = $2`
	// Luật bị matcher ngắt hay bộ lập lịch ngắt không được đưa vào một lượt mới.
	retroQuarantined = `SELECT rule_id FROM siem.rule_state WHERE rule_id = ANY($1) AND (disabled_at IS NOT NULL OR last_error = ANY($2))`
	// Luật theo lịch đang bật mà giờ hẹn đã qua quá 30 giây: máy không theo kịp, và dò lùi là thứ nhường.
	retroLate = `SELECT EXISTS (SELECT 1 FROM siem.rules AS r JOIN siem.rule_state AS s USING (rule_id)
WHERE NOT r.realtime AND r.removed_at IS NULL AND r.mode IN ('record', 'alert') AND s.disabled_at IS NULL
  AND s.next_run_at < now() - interval '30 seconds')`
	signalled = `SELECT signal_id FROM siem.rule_signals WHERE signal_id = ANY($1)`
	// Cảnh báo muộn đã có của một (luật, bản danh sách): khoá cửa sổ của chúng là lúc bản được tạo.
	lateAlerts = `SELECT alert_id, event_count FROM siem.alerts WHERE rule_id = $1 AND window_start = $2 AND run_kind = 'backmatch'`
)

// tableAt là một bản của một bảng, khoá của bộ nhớ đệm.
type tableAt struct {
	name    string
	version int64
}

// stepAt là một bước của một lượt dò, khoá của số lần chạm trần.
type stepAt struct {
	table  string
	target int64
	step   int
}

// Retro là việc dò lùi của một tiến trình jobs. Tạo bằng Service.Retro. Run được gọi tuần tự từ một goroutine (vòng
// việc nền), nên các trường nhớ không cần khoá.
type Retro struct {
	db      DB
	install uuid.UUID
	store   *PostgresState
	signals SignalSink
	events  query.Scanner
	lists   RetroLists
	loader  *Loader
	metrics *Metrics
	log     *slog.Logger
	budget  time.Duration
	told    sync.Map                      // ngoại lệ không biên dịch được, đã log
	tables  map[tableAt]query.LookupTable // bản đã giải: một bản tới một triệu dòng, không giải lại mỗi bước
	strikes map[stepAt]int
}

// Retro dựng việc dò lùi, dùng chung pool, bộ ghi tín hiệu, cách báo tin và số đo của jobs, để cảnh báo muộn không khác
// cảnh báo thường ngoài run_kind. events là kho sự kiện cho việc nền (một luồng, xem storage.Events.Background) và lists
// là các bảng danh sách tải. Chưa đụng tới kho nào; dùng được tới khi Close.
func (s *Service) Retro(events query.Scanner, lists RetroLists) *Retro {
	return &Retro{
		db: s.pool, install: s.install.ID, store: NewPostgresState(s.pool, s.install.ID, s.tell), signals: s.signals,
		events: events, lists: lists, loader: NewLoader(s.pool), metrics: s.metrics, log: s.log.With(logging.KeyJob, RetroJobName),
		budget: retroBudget, tables: map[tableAt]query.LookupTable{}, strikes: map[stepAt]int{},
	}
}

// Job bọc Run thành việc nền, mỗi phút một lượt. Số bước còn lại được xuất ở mọi bản jobs, đọc từ báo cáo đang lưu, nên
// bản không giữ quyền cũng nói đúng.
func (r *Retro) Job() lease.Job {
	return lease.Job{
		Name: RetroJobName, Period: retroEvery, Retry: retroEvery,
		Run: func(ctx context.Context, h *lease.Held) (lease.Outcome, error) { return r.Run(ctx, h.Tx) },
		Observe: func(s lease.Status) {
			report, _ := lease.ReportOf[RetroReport](s)
			pending := 0
			for _, p := range report.Lists {
				pending += p.Pending()
			}
			r.metrics.retroPending.Set(float64(pending))
		},
	}
}

// Run làm một lượt: với mỗi bảng danh sách tải, mở lượt dò khi bảng có bản mới, rồi làm lần lượt các bước cho tới khi
// hết bước, hết thời gian của lượt (Again) hay phải nhường luật theo lịch. Báo cáo nói mỗi bảng đang ở đâu. Lỗi là hạ
// tầng (PostgreSQL, ClickHouse, Kafka): bước đang làm không được chốt và lượt sau làm lại. Chặn tới khi xong hay ctx
// huỷ.
func (r *Retro) Run(ctx context.Context, commit Commit) (lease.Outcome, error) {
	lists, err := r.lists.Lists(ctx)
	if err != nil {
		return lease.Outcome{}, err
	}
	started := time.Now()
	var out lease.Outcome
	var report RetroReport
	for _, list := range lists {
		progress, again, err := r.table(ctx, commit, list, lists, started)
		if err != nil {
			return lease.Outcome{}, fmt.Errorf("retro-match table %s: %w", list.Table, err)
		}
		if progress != nil {
			report.Lists = append(report.Lists, *progress)
		}
		out.Again = out.Again || again
	}
	out.Report = report
	return out, nil
}

// table đưa lượt dò của một bảng đi tiếp. progress nil khi bảng không có gì để dò; again báo còn bước mà lượt này hết
// giờ. lists là mọi bảng danh sách tải, để chép đúng dòng khớp của mọi bảng mà một luật đọc.
func (r *Retro) table(ctx context.Context, commit Commit, list ListVersion, lists []ListVersion, started time.Time) (
	progress *RetroProgress, again bool, err error,
) {
	st, now, err := r.state(ctx, commit, list.Table)
	if err != nil {
		return nil, false, err
	}
	if st.target == 0 {
		if list.Version <= st.scanned {
			return nil, false, nil
		}
		if st, now, err = r.retarget(ctx, commit, list); err != nil || st.target == 0 {
			return nil, false, err
		}
	}
	progress = &RetroProgress{Table: list.Table, Version: st.target, Steps: st.steps, Rules: len(st.rules)}
	if st.rangeEnd.IsZero() && now.Before(st.readyAt.Add(retroWait)) {
		progress.Waiting = RetroWaitVersion
		return progress, false, nil
	}
	rules, err := r.rules(ctx)
	if err != nil {
		return nil, false, err
	}
	if st.rangeEnd.IsZero() {
		names, err := r.eligible(ctx, rules, list.Table)
		if err != nil {
			return nil, false, err
		}
		if len(names) == 0 {
			// Dấu ở lại: luật bật lên sau vẫn được dò. Bản đích được thay bằng bản mới nhất để khoảng giờ không cũ đi.
			progress.Waiting = RetroWaitRule
			if list.Version > st.target {
				if _, _, err := r.retarget(ctx, commit, list); err != nil {
					return nil, false, err
				}
			}
			return progress, false, nil
		}
		err = commit(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, retroBegin, list.Table, names, retroWait)
			return err
		})
		if err != nil {
			return nil, false, fmt.Errorf("start the scan: %w", err)
		}
		if st, _, err = r.state(ctx, commit, list.Table); err != nil {
			return nil, false, err
		}
		progress.Rules = len(st.rules)
		r.log.InfoContext(ctx, "retro-match started", logging.KeyLookup, list.Table, logging.KeyVersion, st.target,
			logging.KeyCount, len(st.rules))
	}
	for st.steps < len(st.rules)*RetroDays {
		if time.Since(started) >= r.budget {
			return progress, true, nil
		}
		late, err := r.overdue(ctx)
		if err != nil {
			return nil, false, err
		}
		if late {
			progress.Waiting = RetroWaitLane
			return progress, false, nil
		}
		if err := r.step(ctx, commit, st, lists, rules); err != nil {
			return nil, false, err
		}
		st.steps++
		progress.Steps = st.steps
	}
	err = commit(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, retroFinish, list.Table, st.target)
		return err
	})
	if err != nil {
		return nil, false, fmt.Errorf("finish the scan: %w", err)
	}
	r.log.InfoContext(ctx, "retro-match finished", logging.KeyLookup, list.Table, logging.KeyVersion, st.target)
	return nil, false, nil
}

// state đọc trạng thái dò của bảng name cùng giờ của PostgreSQL, tạo dòng khi bảng chưa có (đã dò: bản 0, tức lần đầu
// sau nâng cấp dò mọi mục đang có).
func (r *Retro) state(ctx context.Context, commit Commit, name string) (retroState, time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	st := retroState{table: name}
	var (
		readyAt, from, rangeEnd *time.Time
		now                     time.Time
	)
	read := func() error {
		return r.db.QueryRow(ctx, retroRead, name).Scan(&st.scanned, &st.target, &readyAt, &from, &rangeEnd, &st.rules, &st.steps, &now)
	}
	err := read()
	if errors.Is(err, pgx.ErrNoRows) {
		if err = commit(ctx, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, retroAdd, name)
			return err
		}); err == nil {
			err = read()
		}
	}
	if err != nil {
		return retroState{}, time.Time{}, fmt.Errorf("read retro state: %w", err)
	}
	for _, v := range []struct {
		from *time.Time
		to   *time.Time
	}{{readyAt, &st.readyAt}, {from, &st.from}, {rangeEnd, &st.rangeEnd}} {
		if v.from != nil {
			*v.to = *v.from
		}
	}
	return st, now, nil
}

// retarget đặt bản đang chạy của list làm đích của lượt dò kế, rồi đọc lại trạng thái.
func (r *Retro) retarget(ctx context.Context, commit Commit, list ListVersion) (retroState, time.Time, error) {
	err := commit(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, retroTarget, list.Table, list.Version, list.Created)
		return err
	})
	if err != nil {
		return retroState{}, time.Time{}, fmt.Errorf("mark the new version: %w", err)
	}
	return r.state(ctx, commit, list.Table)
}

// rules đọc bộ luật đang chạy, theo mã.
func (r *Retro) rules(ctx context.Context) (map[string]Rule, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	all, err := r.loader.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the rules: %w", err)
	}
	out := make(map[string]Rule, len(all))
	for _, rule := range all {
		out[rule.ID] = rule
	}
	return out, nil
}

// reads báo rule là luật tức thời đang bật có tra bảng table.
func reads(rule Rule, table string) bool {
	return rule.Realtime && rule.Mode.Runs() && rule.Broken == nil && rule.Plan.PerRow() && slices.Contains(rule.Plan.TableNames(), table)
}

// eligible trả mã, theo thứ tự, những luật mà một lượt dò mới của table chạy: tức thời, ghi nhận hay cảnh báo, tra bảng
// đó, biên dịch được và không đang bị ngắt.
func (r *Retro) eligible(ctx context.Context, rules map[string]Rule, table string) ([]string, error) {
	var names []string
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		if reads(rules[id], table) {
			names = append(names, id)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	rows, err := r.db.Query(ctx, retroQuarantined, names, matcherErrors)
	if err != nil {
		return nil, fmt.Errorf("read quarantined rules: %w", err)
	}
	quarantined, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read quarantined rules: %w", err)
	}
	return slices.DeleteFunc(names, func(id string) bool { return slices.Contains(quarantined, id) }), nil
}

// overdue báo có luật theo lịch đang trễ quá 30 giây.
func (r *Retro) overdue(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	var late bool
	if err := r.db.QueryRow(ctx, retroLate).Scan(&late); err != nil {
		return false, fmt.Errorf("check for late scheduled rules: %w", err)
	}
	return late, nil
}

// at trả bản version của bảng name, nhớ lại để một lượt dò giải mỗi bản một lần.
func (r *Retro) at(ctx context.Context, name string, version int64) (query.LookupTable, error) {
	key := tableAt{name, version}
	if t, ok := r.tables[key]; ok {
		return t, nil
	}
	t, err := r.lists.At(ctx, name, version)
	if err != nil {
		return nil, err
	}
	r.tables[key] = t
	return t, nil
}

// overlay là query.Tables mà đúng một bảng được thay bằng một bản chỉ định; bảng khác lấy ở base.
type overlay struct {
	base  query.Tables
	name  string
	table query.LookupTable
}

// Table thực hiện query.Tables.
func (o overlay) Table(name string) (query.LookupTable, bool) {
	if name == o.name {
		return o.table, true
	}
	return o.base.Table(name)
}

// lateEntity gom các sự kiện muộn của một thực thể trong một bước.
type lateEntity struct {
	entity      []ids.EntityField
	count       int64
	first, last time.Time
	sources     map[string]bool
	exception   uuid.UUID // Nil khi có ít nhất một sự kiện không bị chặn
	quota       int       // số tín hiệu còn được ghi
	signals     []Signal  // mới nhất trước
}

// lateMatches là những gì một bước tìm được.
type lateMatches struct {
	entities map[[32]byte]*lateEntity
	order    []*lateEntity // theo lần gặp đầu, tức mới nhất trước
	pending  []Signal      // chờ hỏi siem.rule_signals
	// alerts là số sự kiện đã có của từng cảnh báo muộn của (luật, bản này); room là số cảnh báo còn được mở.
	alerts map[ids.AlertID]int64
	room   int
	full   bool      // có thực thể bị bỏ vì trần cảnh báo
	oldest time.Time // giờ sự kiện cũ nhất đã đọc
}

// step làm bước st.steps: luật rules[st.rules[i/30]] trên ngày i%30, rồi chốt bước. Trả lỗi thì không gì được chốt.
func (r *Retro) step(ctx context.Context, commit Commit, st retroState, lists []ListVersion, rules map[string]Rule) error {
	id, day := st.rules[st.steps/RetroDays], st.steps%RetroDays
	end := st.rangeEnd.Add(-time.Duration(day) * 24 * time.Hour)
	span := query.TimeRange{From: end.Add(-24 * time.Hour), To: end}
	log := r.log.With(logging.KeyRule, id, logging.KeyLookup, st.table, logging.KeyVersion, st.target)
	// gap là khoảng hở của cả ngày này, khi bước bị bỏ.
	gap := func(reason string) []Gap {
		return []Gap{{RuleID: id, Kind: gapEventWindow, Reason: reason, From: span.From, To: span.To}}
	}
	skip := func(outcome string, rule Rule, gaps []Gap) error {
		if err := r.commitStep(ctx, commit, st, rule, nil, nil, gaps); err != nil {
			return err
		}
		r.metrics.retroSteps.WithLabelValues(outcome).Inc()
		return nil
	}

	rule, ok := rules[id]
	switch {
	case ok && rule.Broken != nil && rule.Mode.Runs():
		return skip(retroSkipped, rule, gap(reasonBroken))
	// Người vận hành gỡ, tạm dừng hay đưa luật về nháp giữa chừng: đó là ý họ, không phải khoảng hở.
	case !ok || !reads(rule, st.table):
		return skip(retroSkipped, Rule{ID: id}, nil)
	}

	others := slices.DeleteFunc(slices.Clone(rule.Plan.TableNames()), func(name string) bool { return name == st.table })
	current, err := r.lists.Current(ctx, others)
	if err != nil {
		return err
	}
	var plans [2]*query.Plan // bản đang dò, bản đã dò
	for i, version := range []int64{st.target, st.scanned} {
		table, err := r.at(ctx, st.table, version)
		if err != nil {
			return err
		}
		if plans[i], err = rule.Plan.Bind(overlay{base: current, name: st.table, table: table}); err != nil {
			log.WarnContext(ctx, "retro-match cannot bind the rule to a lookup table, day skipped", logging.KeyError, err)
			return skip(retroSkipped, rule, gap(reasonBroken))
		}
	}
	now, err := r.now(ctx)
	if err != nil {
		return err
	}
	if rule.except, err = activeFilters(ctx, r.store, &r.told, log, rule, now); err != nil {
		return err
	}

	key := stepAt{st.table, st.target, st.steps}
	found, cut, err := r.collect(ctx, st, rule, plans, span, lists)
	if limit, limited := errors.AsType[*query.LimitError](err); limited {
		if limit.Limit != query.LimitRows {
			if r.strikes[key]++; r.strikes[key] < retroStrikes {
				return err
			}
		}
		log.WarnContext(ctx, "retro-match gave up on a day: the event store hit its limit", logging.KeyError, err)
		delete(r.strikes, key)
		return skip(retroLimited, rule, gap(reasonLimit))
	}
	if err != nil {
		return err
	}
	delete(r.strikes, key)

	var gaps []Gap
	if cut || found.full {
		// Phần bị bỏ là phần cũ nhất: kho đưa mới trước.
		to := span.To
		if cut && !found.oldest.IsZero() {
			to = found.oldest.Add(time.Millisecond)
		}
		gaps = []Gap{{RuleID: id, Kind: gapEventWindow, Reason: reasonLimit, From: span.From, To: to}}
	}
	var signals []Signal
	for _, e := range found.order {
		signals = append(signals, e.signals...)
	}
	if err := r.write(ctx, signals); err != nil {
		return err
	}
	outcome := retroOK
	if gaps != nil {
		outcome = retroLimited
	}
	if err := r.commitStep(ctx, commit, st, rule, found, signals, gaps); err != nil {
		return err
	}
	r.metrics.retroSteps.WithLabelValues(outcome).Inc()
	return nil
}

// now trả giờ của PostgreSQL, mốc để xét ngoại lệ còn hạn, như mọi đường phát hiện khác.
func (r *Retro) now(ctx context.Context) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	var now time.Time
	if err := r.db.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("read database clock: %w", err)
	}
	return now, nil
}

// collect đọc trong kho các sự kiện của span khớp plans[0] mà không khớp plans[1], bỏ những sự kiện luật này đã có tín
// hiệu, và gom phần còn lại theo thực thể dưới hai trần: retroSignals tín hiệu một cảnh báo, maxAlertsPerRun cảnh báo
// một (luật, bản). cut báo kho còn dòng sau trần số dòng.
func (r *Retro) collect(ctx context.Context, st retroState, rule Rule, plans [2]*query.Plan, span query.TimeRange,
	lists []ListVersion,
) (found *lateMatches, cut bool, err error) {
	found = &lateMatches{entities: map[[32]byte]*lateEntity{}, alerts: map[ids.AlertID]int64{}}
	rctx, stop := context.WithTimeout(ctx, storeTimeout)
	defer stop()
	rows, err := r.db.Query(rctx, lateAlerts, rule.ID, st.from)
	if err != nil {
		return nil, false, fmt.Errorf("read late alerts: %w", err)
	}
	var (
		name  string
		count int64
	)
	if _, err := pgx.ForEachRow(rows, []any{&name, &count}, func() error {
		var id ids.AlertID
		if _, err := hex.Decode(id[:], []byte(name)); err != nil {
			return err
		}
		found.alerts[id] = count
		return nil
	}); err != nil {
		return nil, false, fmt.Errorf("read late alerts: %w", err)
	}
	found.room = maxAlertsPerRun - len(found.alerts)

	want := slices.Clone(rule.entity)
	for _, e := range rule.except {
		want = append(want, e.filter.Columns()...)
	}
	// Bảng danh sách tải nào luật cũng đọc thì dòng khớp của nó đi theo tín hiệu, như matcher làm (ADR-0056).
	copied := map[string]ListVersion{}
	for _, l := range lists {
		if l.Sources != "" && slices.Contains(plans[0].TableNames(), l.Table) {
			copied[l.Table] = l
		}
	}
	names := slices.Sorted(maps.Keys(copied))
	uses := plans[0].TableUses()

	var failed error // lỗi PostgreSQL gặp giữa lúc đọc: yield không dừng được kho, nên nhớ lại và bỏ phần sau
	cut, err = query.MatchesExcept(ctx, r.events, plans[0], plans[1], span, readable(rule, query.AllSources()), want,
		query.DefaultLimits().ScanRows,
		func(row *query.Row) {
			found.oldest = row.Time
			if failed != nil {
				return
			}
			m := Match{RuleID: rule.ID, Version: rule.Version, Row: row, Lookups: uses, FeedHits: feedHits(plans[0], row, names, copied)}
			// Kho viết event_id đúng 32 ký tự hex.
			if _, err := hex.Decode(m.Event[:], []byte(row.Values[query.FieldEventID])); err != nil {
				return
			}
			signal := instantSignals(rule, []Match{m})[0]
			signal.ID, signal.Revision = ids.InstantSignalID(r.install, rule.ID, m.Event), 1
			if found.pending = append(found.pending, signal); len(found.pending) == retroChunk {
				failed = r.fold(ctx, st, found)
			}
		})
	if err != nil {
		return nil, false, err
	}
	if failed == nil {
		failed = r.fold(ctx, st, found)
	}
	return found, cut, failed
}

// feedHits trả dòng của các bảng danh sách tải mà dòng row đã khớp, cùng dạng mà matcher chép (ADR-0056).
func feedHits(plan *query.Plan, row *query.Row, names []string, lists map[string]ListVersion) []FeedHit {
	if len(names) == 0 {
		return nil
	}
	var out []FeedHit
	for _, h := range plan.Hits(row, names) {
		cell := func(column string) string {
			if i := slices.Index(h.Columns, column); i >= 0 {
				return h.Cells[i]
			}
			return ""
		}
		list := lists[h.Table]
		out = append(out, FeedHit{Table: h.Table, Key: h.Cells[0], Sources: cell(list.Sources), Added: cell(list.Added)})
	}
	return out
}

// fold đưa các tín hiệu đang chờ của found vào phần gom theo thực thể, bỏ những cái đã có trong siem.rule_signals: sự
// kiện đó đã được báo lúc nó tới, hay ở một lượt dò trước.
func (r *Retro) fold(ctx context.Context, st retroState, found *lateMatches) error {
	if len(found.pending) == 0 {
		return nil
	}
	keys := make([][]byte, len(found.pending))
	for i := range found.pending {
		keys[i] = found.pending[i].ID[:]
	}
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	rows, err := r.db.Query(ctx, signalled, keys)
	if err != nil {
		return fmt.Errorf("read rule signals: %w", err)
	}
	known := map[ids.SignalID]bool{}
	var key []byte
	if _, err := pgx.ForEachRow(rows, []any{&key}, func() error {
		known[ids.SignalID(key)] = true
		return nil
	}); err != nil {
		return fmt.Errorf("read rule signals: %w", err)
	}
	for _, s := range found.pending {
		if known[s.ID] {
			continue
		}
		hash := ids.EntityHash(s.Entity)
		e, ok := found.entities[hash]
		if !ok {
			events, open := found.alerts[ids.NewAlertID(r.install, s.RuleID, s.Entity, st.from)]
			switch {
			case open:
			case found.room > 0:
				found.room--
			default:
				found.full = true
				continue
			}
			e = &lateEntity{
				entity: s.Entity, sources: map[string]bool{}, exception: s.Exception, last: s.At,
				quota: int(max(0, retroSignals-events)),
			}
			found.entities[hash] = e
			found.order = append(found.order, e)
		}
		e.count++
		e.first = s.At
		e.sources[s.Origin[0]] = true
		if s.Exception == uuid.Nil {
			e.exception = uuid.Nil
		}
		if len(e.signals) < e.quota {
			e.signals = append(e.signals, s)
		}
	}
	found.pending = found.pending[:0]
	return nil
}

// write ghi các tín hiệu vào events.norm, từng đợt, và chỉ trả nil khi mọi cái đã bền.
func (r *Retro) write(ctx context.Context, signals []Signal) error {
	for batch := range slices.Chunk(signals, retroBatch) {
		wctx, cancel := context.WithTimeout(ctx, signalTimeout)
		err := r.signals.WriteSignals(wctx, batch)
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

// errStale là trạng thái dò đã đổi giữa lúc đọc và lúc chốt: bản khác của jobs đã làm bước này.
var errStale = errors.New("the retro-match state moved on while this step ran")

// commitStep chốt một bước trong một giao dịch: dấu tín hiệu, số khớp của luật, cảnh báo và tin về nó, khoảng hở, và
// số bước đã xong. found nil là bước bị bỏ. signals phải đã bền ở events.norm.
//
// Khoá theo đúng thứ tự: dòng việc (commit đã làm), dòng retro_state, rồi dòng rule_state của luật như đường tức thời
// khoá nó, để cảnh báo muộn và cảnh báo thường của một luật không ghi chen nhau.
func (r *Retro) commitStep(ctx context.Context, commit Commit, st retroState, rule Rule, found *lateMatches, signals []Signal,
	gaps []Gap,
) error {
	ctx, cancel := context.WithTimeout(ctx, commitTimeout)
	defer cancel()
	var (
		written Written
		events  int64
	)
	err := commit(ctx, func(tx pgx.Tx) error {
		written, events = Written{}, 0
		var steps int
		var target int64
		if err := tx.QueryRow(ctx, retroLock, st.table).Scan(&steps, &target); err != nil {
			return fmt.Errorf("lock retro state: %w", err)
		}
		if steps != st.steps || target != st.target {
			return errStale
		}
		// Bước bị bỏ vì luật đã gỡ hay tắt thì không có gì để ghi cho luật, nên không chạm dòng của nó.
		if found != nil && len(found.order) > 0 || len(gaps) > 0 {
			if _, err := tx.Exec(ctx, createRealtimeState, rule.ID, rule.Version); err != nil {
				return fmt.Errorf("create rule state: %w", err)
			}
			if _, err := tx.Exec(ctx, lockState, rule.ID); err != nil {
				return fmt.Errorf("lock rule state: %w", err)
			}
		}
		for _, g := range gaps {
			var fresh bool
			if err := tx.QueryRow(ctx, insertGap, g.RuleID, g.Kind, g.From, g.To, g.Reason).Scan(&fresh); err != nil {
				return fmt.Errorf("record rule gap: %w", err)
			}
			if fresh {
				written.Gaps = append(written.Gaps, g)
			}
		}
		if found != nil && len(found.order) > 0 {
			fresh, suppressed, err := saveSignals(ctx, tx, signals)
			if err != nil {
				return err
			}
			written.Signals, written.Suppressed = len(fresh), suppressed
			if len(fresh) > 0 {
				empty := 0
				for _, s := range signals {
					if s.EmptyEntity && fresh[s.ID] {
						empty++
					}
				}
				if _, err := tx.Exec(ctx, countMatches, rule.ID, len(fresh), empty); err != nil {
					return fmt.Errorf("count rule matches: %w", err)
				}
			}
			var firings []alert.Firing
			for _, e := range found.order {
				// Sự kiện mà đường tức thời ghi dấu chen vào sau lúc lọc đã được nó đếm: trừ ra, không đếm hai lần.
				count := e.count
				for _, s := range e.signals {
					if !fresh[s.ID] {
						count--
					}
				}
				if count == 0 {
					continue
				}
				events += count
				// Không dùng alerting(): nó bỏ cửa sổ kết thúc trước ModeSince để một luật vừa bật không báo chuyện cũ,
				// còn dò lùi chính là báo chuyện cũ. Chế độ và ngoại lệ thì vẫn theo.
				if rule.Mode != ModeAlert || e.exception != uuid.Nil {
					continue
				}
				firings = append(firings, alert.Firing{
					RuleID: rule.ID, RuleVersion: rule.Version, RuleName: rule.Name, Severity: rule.Severity, RuleQuery: rule.Query,
					RuleAuthor: rule.Author, RuleReference: rule.Reference,
					Entity: e.entity, WindowStart: st.from, WindowEnd: st.rangeEnd,
					EventCount: count, FirstEventTime: e.first, LastEventTime: e.last,
					SourceIDs: slices.Sorted(maps.Keys(e.sources)), Additive: true, RunKind: alert.RunBackmatch,
				})
			}
			if err := r.store.record(ctx, tx, firings, &written); err != nil {
				return err
			}
		}
		created := 0
		for _, a := range written.Alerts {
			if a.Outcome == alert.Created {
				created++
			}
		}
		if _, err := tx.Exec(ctx, retroAdvance, st.table, created, events); err != nil {
			return fmt.Errorf("advance retro state: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	announce(ctx, r.log, r.metrics, rule.ID, written)
	r.metrics.retroEvents.Add(float64(events))
	for _, a := range written.Alerts {
		if a.Outcome == alert.Created {
			r.metrics.retroAlerts.Inc()
		}
	}
	return nil
}
