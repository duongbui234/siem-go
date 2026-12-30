package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Nguồn đổi định dạng log hay lệch giờ (LLD 11e). Kiểu hỏng này không làm gì dừng lại: log vẫn vào kho, parser vẫn "đọc
// được", chỉ có một trường lặng lẽ biến mất và luật dùng trường đó không bao giờ kêu nữa. Việc format-check đếm theo nguồn
// mỗi 5 phút, so một giờ vừa qua với bảy ngày trước, và nói ra.

// FormatJobName là tên việc trong siem.job_state.
const FormatJobName = "format-check"

const (
	formatEvery  = 5 * time.Minute
	formatRetry  = time.Minute
	formatBucket = 5 * time.Minute
	// formatSettle là quãng chờ trước khi đếm một khoảng: dòng hiện ra trễ tối đa 30 giây sau ingest_time của nó.
	formatSettle = time.Minute
	// formatCatchUp là phần cũ nhất được đếm bù sau khi việc ngừng: xa hơn thì câu đếm không còn nhỏ.
	formatCatchUp  = time.Hour
	formatRecent   = time.Hour
	formatBaseline = 7 * 24 * time.Hour
	formatKeep     = 8 * 24 * time.Hour
	// maxCoreFields là trần số trường cốt lõi khác nhau trong một câu đếm, để câu không phình theo số parser.
	maxCoreFields = 256
	// maxUsesNamed là số luật, số trang tối đa nêu trong một câu báo.
	maxUsesNamed = 8

	formatDriftKey = "format-drift:"
	sourceClockKey = "source-clock:"
)

const (
	readFormatStates = `SELECT source_id, parser, learned, thin, drifting, skewed, baseline, findings, entered_at
FROM siem.source_format_state ORDER BY source_id FOR UPDATE`

	writeFormatState = `INSERT INTO siem.source_format_state AS s (source_id, parser, learned, thin, drifting, skewed, baseline, findings, entered_at, checked_at)
VALUES ($1, $2, $3, $4, $5, $6, $7::text::jsonb, $8::text::jsonb, $9, now())
ON CONFLICT (source_id) DO UPDATE SET parser = excluded.parser, learned = excluded.learned, thin = excluded.thin, drifting = excluded.drifting,
    skewed = excluded.skewed, baseline = excluded.baseline, findings = excluded.findings, entered_at = excluded.entered_at, checked_at = excluded.checked_at`

	// writeFormatStats ghi đè một khoảng đã đếm, nên đếm lại không cộng đôi.
	writeFormatStats = `INSERT INTO siem.source_format_stats AS s (source_id, bucket, events, unparsed, expected, classified, strange, skewed, skew_seconds, core, suspect)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::jsonb, $11)
ON CONFLICT (source_id, bucket) DO UPDATE SET events = excluded.events, unparsed = excluded.unparsed, expected = excluded.expected,
    classified = excluded.classified, strange = excluded.strange, skewed = excluded.skewed, skew_seconds = excluded.skew_seconds,
    core = excluded.core, suspect = excluded.suspect`

	readFormatKeys  = `SELECT key_hash, first_seen FROM siem.source_format_keys WHERE source_id = $1`
	writeFormatKeys = `INSERT INTO siem.source_format_keys AS k (source_id, key_hash, first_seen, last_seen)
SELECT $1, n.h, n.f, $4 FROM unnest($2::bigint[], $3::timestamptz[]) AS n(h, f)
ON CONFLICT (source_id, key_hash) DO UPDATE SET last_seen = excluded.last_seen`

	// Ba câu cửa sổ: $1 đầu mốc, $2 đầu giờ vừa qua, $3 cuối. Khoảng bị đánh dấu chỉ bị bỏ khỏi mốc, không khỏi giờ vừa qua.
	sumFormats = `SELECT source_id, bucket >= $2 AS recent, sum(events)::bigint, sum(unparsed)::bigint, sum(expected)::bigint,
    sum(classified)::bigint, sum(strange)::bigint, sum(skewed)::bigint
FROM siem.source_format_stats WHERE bucket >= $1 AND bucket < $3 AND (bucket >= $2 OR NOT suspect) GROUP BY source_id, recent`
	sumFormatCores = `SELECT source_id, bucket >= $2 AS recent, c.key, sum(c.value::bigint)::bigint
FROM siem.source_format_stats CROSS JOIN LATERAL jsonb_each_text(core) AS c
WHERE bucket >= $1 AND bucket < $3 AND (bucket >= $2 OR NOT suspect) GROUP BY source_id, recent, c.key`
	latestFormats = `SELECT DISTINCT ON (source_id) source_id, events, skewed, skew_seconds FROM siem.source_format_stats
WHERE bucket >= $1 AND bucket < $2 AND events > 0 ORDER BY source_id, bucket DESC`
)

// FormatCount là số đếm của một nguồn trong một khoảng ingest_time, như kho trả. Nghĩa từng số ở LLD 11e mục 3.
type FormatCount struct {
	Source     string
	Events     uint64
	Unparsed   uint64
	Expected   uint64
	Classified uint64
	Skewed     uint64
	SkewMedian int64    // giây
	Core       []uint64 // cùng thứ tự với core đã hỏi
	Shapes     []KeyShape
}

// KeyShape là một tập băm khoá unmapped và số dòng mang đúng tập đó.
type KeyShape struct {
	Keys   []int64
	Events uint64
}

// FormatCounter đếm các sự kiện vào kho trong [from, to); skew là độ lệch giờ từ đó một dòng tính là lệch.
type FormatCounter func(ctx context.Context, from, to time.Time, core []string, skew time.Duration) ([]FormatCount, error)

// FormatSource là một nguồn còn hoạt động, cùng những gì việc này cần biết về parser của nó.
type FormatSource struct {
	ID     string
	Parser string   // tên parser, cho câu báo
	Mark   string   // đổi khi đầu ra của parser có thể đã đổi (LLD 11e mục 4.3)
	Core   []string // khoá core của tệp parser; rỗng với parser không khai
}

// FormatUses là những gì đang đọc một trong các trường được hỏi.
type FormatUses struct {
	Rules []string // id của luật đang chạy
	Pages []string // id của trang đi kèm: dashboard, hay "profiles/<loại>" cho trang hồ sơ
}

// FormatConfig là những gì việc format-check cần; mọi trường bắt buộc.
type FormatConfig struct {
	DB lease.DB
	// Now trả giờ của kho: khoảng được chia theo ingest_time do kho đóng dấu.
	Now     func(ctx context.Context) (time.Time, error)
	Count   FormatCounter
	Sources func(ctx context.Context) ([]FormatSource, error) // xếp theo tên
	// Uses tìm luật và trang đang đọc một trong fields. monitor không được biết detect hay dashboard, nên app đưa vào.
	Uses func(ctx context.Context, fields []string) (FormatUses, error)
}

// FormatReport là kết quả một lượt, lưu trong job_state.
type FormatReport struct {
	Until   time.Time `json:"until"` // đã đếm tới đây
	Sources int       `json:"sources"`
}

// FormatJob là việc nền báo nguồn đổi định dạng hay lệch giờ, mỗi 5 phút. Kho hay PostgreSQL không trả lời thì lượt hỏng:
// không ghi gì, mốc không dời, và không sự cố nào mở hay đóng (INV-06).
func FormatJob(cfg FormatConfig) lease.Job {
	return lease.Job{Name: FormatJobName, Period: formatEvery, Retry: formatRetry, Run: cfg.run}
}

// countedBucket là số đếm của một khoảng 5 phút bắt đầu lúc at.
type countedBucket struct {
	at   time.Time
	rows map[string]FormatCount // theo nguồn
}

// run là một lượt (LLD 11e mục 4): hỏi kho các khoảng đã khép mà chưa đếm, rồi ghi, xét và lưu trong một giao dịch.
func (cfg FormatConfig) run(ctx context.Context, h *lease.Held) (lease.Outcome, error) {
	status, err := lease.ReadStatus(ctx, cfg.DB, FormatJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return lease.Outcome{}, err
	}
	old, _ := lease.ReportOf[FormatReport](status) // chưa có, hay của một bản khác: bắt đầu từ một giờ trước
	now, err := cfg.Now(ctx)
	if err != nil {
		return lease.Outcome{}, fmt.Errorf("read the time of the event store: %w", err)
	}
	end := now.UTC().Add(-formatSettle).Truncate(formatBucket)
	from := end.Add(-formatCatchUp)
	if old.Until.After(from) {
		from = old.Until.UTC()
	}
	sources, err := cfg.Sources(ctx)
	if err != nil {
		return lease.Outcome{}, err
	}
	core := unionCore(sources)
	var counted []countedBucket
	at := from
	for ; at.Before(end); at = at.Add(formatBucket) {
		rows, err := cfg.Count(ctx, at, at.Add(formatBucket), core, FormatSkew)
		if err != nil {
			return lease.Outcome{}, err
		}
		b := countedBucket{at: at, rows: map[string]FormatCount{}}
		for _, r := range rows {
			b.rows[r.Source] = r
		}
		counted = append(counted, b)
	}
	var states map[string]formatState
	if err := h.Tx(ctx, func(tx pgx.Tx) (err error) {
		states, err = applyFormats(ctx, tx, sources, core, counted, end)
		return err
	}); err != nil {
		return lease.Outcome{}, fmt.Errorf("record what the sources send: %w", err)
	}
	// Mốc không lùi khi đồng hồ của kho lùi: at khi đó vẫn là mốc cũ.
	return lease.Outcome{Report: FormatReport{Until: at, Sources: len(sources)}, Problems: cfg.problems(ctx, sources, states)}, nil
}

// unionCore trả mọi trường cốt lõi của mọi nguồn, không trùng, xếp theo tên, tối đa maxCoreFields.
func unionCore(sources []FormatSource) []string {
	var out []string
	for _, s := range sources {
		out = append(out, s.Core...)
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), maxCoreFields)]
}

// applyFormats ghi số đếm mới, xét từng nguồn và lưu trạng thái, trong giao dịch tx của lần chạy. Các dòng trạng thái bị
// khoá từ đầu, nên một lệnh accept-format chạy cùng lúc đợi giao dịch này xong rồi mới xoá, không bị ghi đè lại. end là cuối
// khoảng mới nhất đã đếm.
func applyFormats(ctx context.Context, tx pgx.Tx, sources []FormatSource, core []string, counted []countedBucket, end time.Time) (map[string]formatState, error) {
	states, err := readStates(ctx, tx)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(sources))
	for i, s := range sources {
		ids[i] = s.ID
	}
	// Nguồn đã bỏ hay đã thu hồi hết danh tính: quên hết, nên sự cố của nó đóng.
	for _, table := range []string{"siem.source_format_state", "siem.source_format_stats", "siem.source_format_keys"} {
		if _, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE source_id <> ALL ($1)", ids); err != nil {
			return nil, fmt.Errorf("forget sources that are gone: %w", err)
		}
	}
	for _, s := range sources {
		st, known := states[s.ID]
		if !known {
			st = formatState{Parser: s.Mark, Thin: true}
		}
		if err := countSource(ctx, tx, s, &st, core, counted); err != nil {
			return nil, fmt.Errorf("source %s: %w", s.ID, err)
		}
		states[s.ID] = st
	}
	hourFrom := end.Add(-formatRecent)
	sums, err := readWindows(ctx, tx, hourFrom.Add(-formatBaseline), hourFrom, end)
	if err != nil {
		return nil, err
	}
	out := map[string]formatState{}
	for _, s := range sources {
		old := states[s.ID]
		var w sourceWindows // nguồn chưa gửi dòng nào thì mọi cửa sổ rỗng
		if got := sums[s.ID]; got != nil {
			w = *got
		}
		next := judge(old, w.hour, w.latest, w.base, s.Core)
		switch {
		case !next.Drifting:
			next.Entered = nil
			if old.Drifting { // giờ vừa qua đã đạt ngưỡng ra, nên nó được vào mốc lại
				if _, err := tx.Exec(ctx, "UPDATE siem.source_format_stats SET suspect = false WHERE source_id = $1 AND bucket >= $2", s.ID, hourFrom); err != nil {
					return nil, fmt.Errorf("source %s: trust the last hour again: %w", s.ID, err)
				}
			}
		case !old.Drifting:
			next.Entered = &end
			// Giờ vừa qua là lúc đã đổi: nó không được vào mốc, và khoá thấy lần đầu trong đó chưa được coi là đã biết.
			if _, err := tx.Exec(ctx, "UPDATE siem.source_format_stats SET suspect = true WHERE source_id = $1 AND bucket >= $2", s.ID, hourFrom); err != nil {
				return nil, fmt.Errorf("source %s: set the last hour aside: %w", s.ID, err)
			}
			if _, err := tx.Exec(ctx, "DELETE FROM siem.source_format_keys WHERE source_id = $1 AND first_seen >= $2", s.ID, hourFrom); err != nil {
				return nil, fmt.Errorf("source %s: forget the newest keys: %w", s.ID, err)
			}
		}
		if err := writeState(ctx, tx, s.ID, next); err != nil {
			return nil, err
		}
		out[s.ID] = next
	}
	if _, err := tx.Exec(ctx, "DELETE FROM siem.source_format_stats WHERE bucket < $1", end.Add(-formatKeep)); err != nil {
		return nil, fmt.Errorf("drop old format counts: %w", err)
	}
	if _, err := tx.Exec(ctx, "DELETE FROM siem.source_format_keys WHERE last_seen < $1", end.Add(-formatKeep)); err != nil {
		return nil, fmt.Errorf("drop old format keys: %w", err)
	}
	return out, nil
}

// countSource xử lý phần đổi parser của nguồn s rồi ghi số đếm và khoá mới của nó. st được sửa tại chỗ.
func countSource(ctx context.Context, tx pgx.Tx, s FormatSource, st *formatState, core []string, counted []countedBucket) error {
	if st.Parser != s.Mark {
		// Đang đổi thì giữ mốc đóng băng: sửa parser chỉ đóng sự cố khi số thật sự về. Không đang đổi thì mốc cũ là đầu ra
		// của parser cũ, không còn nghĩa (LLD 11e mục 4.3).
		if !st.Drifting {
			if _, err := tx.Exec(ctx, "DELETE FROM siem.source_format_stats WHERE source_id = $1", s.ID); err != nil {
				return fmt.Errorf("restart the baseline: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM siem.source_format_keys WHERE source_id = $1", s.ID); err != nil {
			return fmt.Errorf("relearn the keys: %w", err)
		}
		st.Parser, st.Learned = s.Mark, 0
	}
	rows, err := tx.Query(ctx, readFormatKeys, s.ID)
	if err != nil {
		return fmt.Errorf("read known keys: %w", err)
	}
	known := map[int64]time.Time{}
	var (
		hash  int64
		first time.Time
	)
	if _, err := pgx.ForEachRow(rows, []any{&hash, &first}, func() error { known[hash] = first; return nil }); err != nil {
		return fmt.Errorf("read known keys: %w", err)
	}
	for _, b := range counted {
		row, ok := b.rows[s.ID]
		if !ok {
			continue
		}
		strange, seen := strangeLines(known, st, b.at, row.Events, row.Shapes)
		has := map[string]uint64{}
		for i, field := range core {
			if slices.Contains(s.Core, field) && i < len(row.Core) {
				has[field] = row.Core[i]
			}
		}
		cores, err := json.Marshal(has)
		if err != nil {
			return fmt.Errorf("encode core counts: %w", err)
		}
		if _, err := tx.Exec(ctx, writeFormatStats, s.ID, b.at, row.Events, row.Unparsed, row.Expected, row.Classified, strange,
			row.Skewed, row.SkewMedian, string(cores), st.Drifting); err != nil {
			return fmt.Errorf("record counts: %w", err)
		}
		hashes := slices.Sorted(maps.Keys(seen))
		firsts := make([]time.Time, len(hashes))
		for i, h := range hashes {
			firsts[i] = seen[h]
		}
		if _, err := tx.Exec(ctx, writeFormatKeys, s.ID, hashes, firsts, b.at); err != nil {
			return fmt.Errorf("record keys: %w", err)
		}
	}
	return nil
}

// readStates đọc và khoá trạng thái của mọi nguồn.
func readStates(ctx context.Context, tx pgx.Tx) (map[string]formatState, error) {
	rows, err := tx.Query(ctx, readFormatStates)
	if err != nil {
		return nil, fmt.Errorf("read format states: %w", err)
	}
	var (
		out = map[string]formatState{}
		id  string
		st  formatState
	)
	scan := []any{&id, &st.Parser, &st.Learned, &st.Thin, &st.Drifting, &st.Skewed, &st.Baseline, &st.Findings, &st.Entered}
	if _, err := pgx.ForEachRow(rows, scan, func() error {
		out[id] = st
		st = formatState{} // json.Unmarshal ghi đè vào giá trị cũ: bắt đầu lại từ rỗng cho dòng sau
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read format states: %w", err)
	}
	return out, nil
}

// writeState ghi trạng thái của một nguồn.
func writeState(ctx context.Context, tx pgx.Tx, source string, st formatState) error {
	var baseline *string
	if st.Baseline != nil {
		raw, err := json.Marshal(st.Baseline)
		if err != nil {
			return fmt.Errorf("encode baseline: %w", err)
		}
		s := string(raw)
		baseline = &s
	}
	findings, err := json.Marshal(st.Findings)
	if err != nil {
		return fmt.Errorf("encode findings: %w", err)
	}
	if _, err := tx.Exec(ctx, writeFormatState, source, st.Parser, st.Learned, st.Thin, st.Drifting, st.Skewed, baseline, string(findings), st.Entered); err != nil {
		return fmt.Errorf("record format state of %s: %w", source, err)
	}
	return nil
}

// sourceWindows là ba cửa sổ mà judge cần của một nguồn.
type sourceWindows struct{ hour, base, latest formatWindow }

// readWindows cộng số đếm của mỗi nguồn: giờ vừa qua [hourFrom, end), mốc [baseFrom, hourFrom) không tính khoảng bị đánh
// dấu, và khoảng mới nhất có dòng trong giờ vừa qua.
func readWindows(ctx context.Context, tx pgx.Tx, baseFrom, hourFrom, end time.Time) (map[string]*sourceWindows, error) {
	out := map[string]*sourceWindows{}
	// of trả cửa sổ của một nguồn, tạo ở lần đầu.
	of := func(id string) *sourceWindows {
		if out[id] == nil {
			out[id] = &sourceWindows{hour: formatWindow{Core: map[string]uint64{}}, base: formatWindow{Core: map[string]uint64{}}}
		}
		return out[id]
	}
	// pick trả giờ vừa qua hay mốc.
	pick := func(id string, recent bool) *formatWindow {
		if recent {
			return &of(id).hour
		}
		return &of(id).base
	}
	rows, err := tx.Query(ctx, sumFormats, baseFrom, hourFrom, end)
	if err != nil {
		return nil, fmt.Errorf("add up format counts: %w", err)
	}
	var (
		id     string
		recent bool
		w      formatWindow
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &recent, &w.Events, &w.Unparsed, &w.Expected, &w.Classified, &w.Strange, &w.Skewed}, func() error {
		to := pick(id, recent)
		core := to.Core
		*to = w
		to.Core = core
		return nil
	}); err != nil {
		return nil, fmt.Errorf("add up format counts: %w", err)
	}
	rows, err = tx.Query(ctx, sumFormatCores, baseFrom, hourFrom, end)
	if err != nil {
		return nil, fmt.Errorf("add up core fields: %w", err)
	}
	var (
		field string
		n     uint64
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &recent, &field, &n}, func() error { pick(id, recent).Core[field] = n; return nil }); err != nil {
		return nil, fmt.Errorf("add up core fields: %w", err)
	}
	rows, err = tx.Query(ctx, latestFormats, hourFrom, end)
	if err != nil {
		return nil, fmt.Errorf("read the newest counts: %w", err)
	}
	var events, skewed uint64
	var median int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &events, &skewed, &median}, func() error {
		of(id).latest = formatWindow{Events: events, Skewed: skewed, SkewMedian: median}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read the newest counts: %w", err)
	}
	return out, nil
}

// problems trả sự cố của mọi nguồn đang đổi định dạng hay lệch giờ. Nó đọc trạng thái, không đọc lượt đếm này, nên một
// lượt không có khoảng mới vẫn giữ đủ sự cố đang đúng. Không đọc được luật hay trang thì vẫn báo.
func (cfg FormatConfig) problems(ctx context.Context, sources []FormatSource, states map[string]formatState) []lease.Problem {
	var out []lease.Problem
	for _, s := range sources {
		st := states[s.ID]
		if st.Drifting {
			out = append(out, lease.Problem{Key: formatDriftKey + s.ID, Text: cfg.driftText(ctx, s, st.Findings)})
		}
		if st.Skewed && st.Findings.Skew != nil {
			out = append(out, lease.Problem{Key: sourceClockKey + s.ID, Text: clockText(s.ID, *st.Findings.Skew)})
		}
	}
	return out
}

// driftText viết câu báo đổi định dạng. Trong đó chỉ có tên nguồn, parser, trường do parser khai, id luật, id trang và con
// số: không tên khoá lạ hay nội dung log nào (T-17).
func (cfg FormatConfig) driftText(ctx context.Context, s FormatSource, f Findings) string {
	var what, lost []string
	for _, d := range f.Fields {
		// class_uid là trường ngầm mà gần như luật nào cũng đọc: đem nó đi hỏi thì danh sách thành "mọi luật" và không chỉ được gì.
		if d.Field != classField {
			lost = append(lost, d.Field)
		}
		what = append(what, fmt.Sprintf("%s còn %s (trước %s)", fieldWords(d.Field), percent(d.Now), percent(d.Base)))
	}
	if f.Unparsed != nil {
		what = append(what, fmt.Sprintf("dòng không hiểu %s (trước %s)", percent(f.Unparsed.Now), percent(f.Unparsed.Base)))
	}
	if f.Strange != nil {
		what = append(what, fmt.Sprintf("dòng có khoá lạ %s (trước %s)", percent(f.Strange.Now), percent(f.Strange.Base)))
	}
	text := fmt.Sprintf("nguồn %s (parser %s) đã đổi định dạng trong một giờ qua: %s", s.ID, s.Parser, strings.Join(what, "; "))
	// Không trường khai nào mất hẳn (chỉ mất lớp, hay dòng không hiểu, khoá lạ tăng) thì thứ có thể mất là mọi trường cốt lõi
	// của parser.
	if len(lost) == 0 {
		lost = s.Core
	}
	if len(lost) > 0 {
		uses, err := cfg.Uses(ctx, lost)
		switch {
		case err != nil:
			text += ". Không đọc được danh sách luật và trang đang dùng"
		case len(uses.Rules) == 0 && len(uses.Pages) == 0:
			text += ". Không luật hay trang nào đang đọc " + strings.Join(lost, ", ")
		default:
			var by []string
			if len(uses.Rules) > 0 {
				by = append(by, "luật "+named(uses.Rules))
			}
			if len(uses.Pages) > 0 {
				by = append(by, "trang "+named(uses.Pages))
			}
			text += ". Đang đọc " + strings.Join(lost, ", ") + ": " + strings.Join(by, "; ")
		}
	}
	return text + ". Sửa parser; nếu định dạng mới là đúng thì chạy siemctl source accept-format " + s.ID
}

// clockText viết câu báo giờ lệch. Độ lệch dương là giờ đọc ra đi trước giờ nhận, thường do khai sai múi giờ.
func clockText(source string, k Skew) string {
	by := ""
	if k.Seconds != 0 {
		side := "trước"
		if k.Seconds < 0 {
			side = "sau"
		}
		by = fmt.Sprintf(", chừng %s %s giờ nhận", Span(time.Duration(max(k.Seconds, -k.Seconds))*time.Second), side)
	}
	return fmt.Sprintf("nguồn %s: giờ ghi trong log lệch từ %s trở lên ở %s dòng trong một giờ qua%s, nên sự kiện rơi ra ngoài cửa sổ của "+
		"luật. Kiểm múi giờ của nguồn (siemctl source update %s -tz <Vùng/Thành_phố>) và đồng hồ của máy gửi", source, Span(FormatSkew), percent(k.Share), by, source)
}

// percent viết một tỉ lệ 0 tới 1 thành phần trăm tròn.
func percent(share float64) string { return fmt.Sprintf("%.0f%%", 100*share) }

// fieldWords đổi trường ngầm class_uid thành chữ người đọc hiểu.
func fieldWords(field string) string {
	if field == classField {
		return "dòng có lớp OCSF (class_uid)"
	}
	return "trường " + field
}

// named nối tối đa maxUsesNamed tên, thêm "…" khi còn nữa.
func named(names []string) string {
	text := strings.Join(names[:min(len(names), maxUsesNamed)], ", ")
	if len(names) > maxUsesNamed {
		text += ", …"
	}
	return text
}

// FormatStatus là trạng thái định dạng của một nguồn như trang Nguồn và siemctl cho người xem.
type FormatStatus struct {
	Label     string // "ổn", "chưa đủ mẫu", "đã đổi: …", "giờ lệch …"
	Bad       bool   // đang đổi định dạng hay lệch giờ: cần người xem
	CheckedAt time.Time
}

// ReadFormats trả trạng thái của mọi nguồn mà format-check đã xét. Chỉ đọc.
func ReadFormats(ctx context.Context, db lease.DB) (map[string]FormatStatus, error) {
	rows, err := db.Query(ctx, "SELECT source_id, thin, drifting, skewed, findings, checked_at FROM siem.source_format_state")
	if err != nil {
		return nil, fmt.Errorf("read source formats: %w", err)
	}
	var (
		out                    = map[string]FormatStatus{}
		id                     string
		thin, drifting, skewed bool
		findings               Findings
		checked                time.Time
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &thin, &drifting, &skewed, &findings, &checked}, func() error {
		out[id] = FormatStatus{Label: formatLabel(thin, drifting, skewed, findings), Bad: drifting || skewed, CheckedAt: checked}
		findings = Findings{}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read source formats: %w", err)
	}
	return out, nil
}

// formatLabel viết một ô ngắn cho bảng.
func formatLabel(thin, drifting, skewed bool, f Findings) string {
	var parts []string
	if drifting {
		var what []string
		for _, d := range f.Fields {
			what = append(what, d.Field)
		}
		if f.Unparsed != nil {
			what = append(what, "dòng không hiểu")
		}
		if f.Strange != nil {
			what = append(what, "khoá lạ")
		}
		parts = append(parts, "đã đổi: "+strings.Join(what, ", "))
	}
	if skewed && f.Skew != nil {
		sign := "+"
		if f.Skew.Seconds < 0 {
			sign = "-"
		}
		parts = append(parts, "giờ lệch "+sign+Span(time.Duration(max(f.Skew.Seconds, -f.Skew.Seconds))*time.Second))
	}
	switch {
	case len(parts) > 0:
		return strings.Join(parts, "; ")
	case thin:
		return "chưa đủ mẫu"
	}
	return "ổn"
}

// AcceptFormat quên mọi thứ đã đếm về nguồn source, trong giao dịch tx: định dạng hiện tại thành định dạng mới, mốc dựng lại
// từ đầu, và sự cố đổi định dạng đóng ở lượt format-check sau. Trả false khi chưa đếm gì về nguồn đó.
func AcceptFormat(ctx context.Context, tx pgx.Tx, source string) (bool, error) {
	forgot := false
	// Dòng trạng thái xoá trước: nó đang bị khoá khi một lượt đang ghi, nên lệnh này đợi lượt đó xong rồi mới xoá tiếp.
	for _, table := range []string{"siem.source_format_state", "siem.source_format_stats", "siem.source_format_keys"} {
		tag, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE source_id = $1", source)
		if err != nil {
			return false, fmt.Errorf("forget the format of %s: %w", source, err)
		}
		forgot = forgot || tag.RowsAffected() > 0
	}
	return forgot, nil
}
