package detect

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là đường của luật tức thời trong jobs (LLD 12 mục 3.7): matcher đã khớp, ở đây là ngoại lệ, tín hiệu vào
// kho, thời gian nguội, cảnh báo và thông báo. Nó dùng đúng những hàm mà luật theo lịch dùng (eventEntity, blockedBy,
// PendingSignals, alert.Record), để hai nguồn tín hiệu không cư xử khác nhau. Khác một chỗ: luật theo lịch đếm lại cả
// cửa sổ trong kho, còn ở đây kho có thể chưa nhận sự kiện, nên cảnh báo được cộng số tín hiệu mới.

// maxRevisions là số bản luật đã biên dịch được nhớ; quá thì quên hết và biên dịch lại dần. Số bản đang bay cùng lúc
// xấp xỉ số luật tức thời, nên trần chỉ chạm khi có người sửa luật liên tục trong thời gian rất dài.
const maxRevisions = 4 * MaxRealtimeRules

const (
	// Định nghĩa lấy từ đúng phiên bản đã khớp; chế độ và mốc vào chế độ lấy từ dòng hiện tại của luật, nên đổi một
	// luật về "chỉ ghi nhận" làm tín hiệu còn trong hàng thôi kêu (LLD 12 mục 3.7).
	realtimeDefinition = `SELECT r.mode, r.mode_since, r.removed_at IS NOT NULL, v.source
FROM siem.rules AS r LEFT JOIN siem.rule_versions AS v ON v.rule_id = r.rule_id AND v.version = $2
WHERE r.rule_id = $1`
	// Luật tức thời không qua bộ lịch nên có thể chưa có dòng trạng thái. Dòng đó là thứ để khoá và để đếm số khớp.
	createRealtimeState = `INSERT INTO siem.rule_state (rule_id, rule_version, config_version, covered_until)
VALUES ($1, 1, $2, now()) ON CONFLICT (rule_id) DO NOTHING`
	lockState = `SELECT 1 FROM siem.rule_state WHERE rule_id = $1 FOR UPDATE`
)

// Match là một lần khớp của luật tức thời mà matcher đã gửi và jobs đã giải.
type Match struct {
	RuleID  string
	Version int32 // phiên bản matcher đã khớp
	Event   ids.EventID
	// Row là sự kiện đúng dạng mà thực thể và ngoại lệ đọc (match.EventRow). Không được nil; Apply không sửa nó.
	Row *query.Row
	// Lookups là các bảng tra mà luật đã đọc khi khớp, mỗi bảng với số bản của nó (LLD 12 mục 3.10.4). Rỗng là luật
	// không tra bảng.
	Lookups []query.TableUse
	// FeedHits là các dòng của bảng danh sách tải mà sự kiện đã khớp, matcher chép lại lúc khớp (ADR-0056).
	FeedHits []FeedHit
}

// FeedHit là một dòng của bảng danh sách tải mà một sự kiện đã khớp. Bảng đó đổi mỗi ngày, nên lần khớp tự mang dòng
// nó đã khớp thay vì để người xem tra lại.
type FeedHit struct {
	Table   string
	Key     string // khoá đã khớp: một địa chỉ hay một dải
	Sources string // tên các danh sách có khoá đó, cách nhau bằng dấu phẩy
	Added   string // ngày khoá vào bảng, UTC, dạng 2006-01-02
}

// Applied đếm những lần khớp Apply bỏ qua vì luật, cho số đo của người gọi. Tín hiệu và cảnh báo đã có số đo riêng của
// jobs.
type Applied struct {
	Unknown int // (luật, bản) không có trong bảng, hay bản đó không phải luật tức thời đọc được
	Removed int // luật đã gỡ
}

// Realtime đưa các lần khớp của matcher tới cảnh báo. Chỉ một goroutine dùng: bộ đọc topic alert.
type Realtime struct {
	store    *PostgresState
	db       DB
	install  install.Identity
	signals  SignalSink
	metrics  *Metrics
	log      *slog.Logger
	verified bool // database đã được xác nhận là của bản cài này
	// revisions nhớ bản đã biên dịch theo "mã@bản", kể cả bản không dùng được: một phiên bản đã lưu không bao giờ đổi.
	revisions map[string]Rule
	// told nhớ những cảnh báo vận hành đã log một lần (ngoại lệ không còn hợp, bản luật không dùng được).
	told sync.Map
}

// Realtime dựng đường xử lý của luật tức thời, dùng chung pool PostgreSQL, bộ ghi tín hiệu, cách báo tin và số đo của
// jobs, để một cảnh báo tức thời không khác cảnh báo theo lịch. Chưa đụng tới kho nào. Dùng được tới khi Close.
func (s *Service) Realtime() *Realtime {
	return &Realtime{
		store: NewPostgresState(s.pool, s.install.ID, s.tell), db: s.pool, install: s.install,
		signals: s.signals, metrics: s.metrics, log: s.log, revisions: map[string]Rule{},
	}
}

// ruleMatches là các lần khớp của một bản luật trong một lô, giữ thứ tự tới.
type ruleMatches struct {
	rule    string
	version int32
	matches []Match
}

// byRule chia một lô theo (luật, bản), theo thứ tự lần đầu mỗi cặp xuất hiện, và bỏ lần khớp lặp của cùng một sự kiện:
// matcher đọc lại một lô thì gửi lại đúng tín hiệu đó, có khi nằm chung một lô của jobs.
func byRule(matches []Match) []ruleMatches {
	type key struct {
		rule    string
		version int32
	}
	type event struct {
		rule string
		id   ids.EventID
	}
	at := map[key]int{}
	seen := make(map[event]bool, len(matches))
	var out []ruleMatches
	for _, m := range matches {
		if seen[event{m.RuleID, m.Event}] {
			continue
		}
		seen[event{m.RuleID, m.Event}] = true
		k := key{m.RuleID, m.Version}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, ruleMatches{rule: m.RuleID, version: m.Version})
		}
		out[i].matches = append(out[i].matches, m)
	}
	return out
}

// Apply đưa một lô lần khớp qua ngoại lệ, tín hiệu và cảnh báo. Trả nil CHỈ KHI mọi tín hiệu đã bền ở events.norm và
// mọi cảnh báo đã vào PostgreSQL; người gọi chỉ được commit offset khi đó. Trả lỗi thì gọi lại với đúng lô ấy: phần đã
// làm không làm lại (INV-05), vì dấu "đã ghi" của tín hiệu nằm cùng giao dịch với cảnh báo.
//
// Lỗi riêng của một luật không chặn luật khác trong lô. Lỗi hạ tầng (Kafka, PostgreSQL không tới được, hàng đợi đầy)
// thì dừng ngay, vì luật sau cũng gặp đúng lỗi đó và mỗi lần thử phải chờ hết hạn. Chặn tới khi xong hay ctx huỷ.
func (h *Realtime) Apply(ctx context.Context, matches []Match) (Applied, error) {
	var out Applied
	if len(matches) == 0 {
		return out, nil
	}
	now, err := h.ready(ctx)
	if err != nil {
		return out, err
	}
	var errs []error
	for _, group := range byRule(matches) {
		if err := h.apply(ctx, group, now, &out); err != nil {
			errs = append(errs, fmt.Errorf("apply matches of rule %s version %d: %w", group.rule, group.version, err))
			_, sink := errors.AsType[*SinkError](err)
			if ctx.Err() != nil || sink || errclass.Of(err) == errclass.Transient {
				break
			}
		}
	}
	return out, errors.Join(errs...)
}

// ready kiểm database là của bản cài này (một lần) và trả giờ của PostgreSQL, mốc để xét ngoại lệ còn hạn. Dùng đồng hồ
// của PostgreSQL như luật theo lịch, để hai đường không lệch nhau về việc một ngoại lệ đã hết hạn chưa.
func (h *Realtime) ready(ctx context.Context) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	if !h.verified {
		if err := install.Check(ctx, h.db, h.install); err != nil {
			return time.Time{}, err
		}
		h.verified = true
	}
	var now time.Time
	if err := h.db.QueryRow(ctx, "SELECT now()").Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("read database clock: %w", err)
	}
	return now, nil
}

// apply xử lý các lần khớp của một bản luật: định nghĩa, ngoại lệ, tín hiệu vào events.norm, rồi một giao dịch
// PostgreSQL. Thứ tự "Kafka trước, PostgreSQL sau" giống luật theo lịch: chết ở giữa thì lần sau ghi lại đúng tín hiệu
// cùng mã, kho giữ một. Luật không còn dùng được thì đếm vào out và bỏ qua, không phải lỗi: thử lại không làm nó khá hơn.
func (h *Realtime) apply(ctx context.Context, group ruleMatches, now time.Time, out *Applied) error {
	log := h.log.With(logging.KeyRule, group.rule)
	rule, removed, err := h.definition(ctx, group.rule, group.version)
	switch {
	case err != nil:
		return err
	case removed:
		out.Removed += len(group.matches)
		return nil
	case rule.Broken != nil:
		out.Unknown += len(group.matches)
		key := group.rule + "@" + strconv.Itoa(int(group.version))
		if _, done := h.told.LoadOrStore(key, true); !done {
			log.ErrorContext(ctx, "dropping matches of a rule version this process cannot use",
				logging.KeyVersion, group.version, logging.KeyError, rule.Broken)
		}
		return nil
	}
	if rule.except, err = activeFilters(ctx, h.store, &h.told, log, rule, now); err != nil {
		return err
	}
	signals := instantSignals(rule, group.matches)
	rctx, stopRead := context.WithTimeout(ctx, storeTimeout)
	defer stopRead()
	pending, err := h.store.PendingSignals(rctx, nil, signals)
	if err != nil || len(pending) == 0 {
		return err
	}
	wctx, stopWrite := context.WithTimeout(ctx, signalTimeout)
	defer stopWrite()
	if err := h.signals.WriteSignals(wctx, pending); err != nil {
		return err
	}
	cctx, stopCommit := context.WithTimeout(ctx, commitTimeout)
	defer stopCommit()
	written, err := h.store.CommitMatched(cctx, rule, pending)
	if err != nil {
		return err
	}
	announce(ctx, log, h.metrics, rule.ID, written)
	return nil
}

// errNotRealtime là một bản luật có trong bảng mà không phải luật tức thời, hay không có bản đó.
var errNotRealtime = errors.New("this version of the rule is missing or is not a realtime rule")

// definition trả bản version của luật id, mang chế độ hiện tại của luật. removed = true khi luật đã bị gỡ. Bản không
// có, không biên dịch được hay không phải luật tức thời trả về với Broken đặt, không kèm lỗi: lỗi chỉ dành cho việc
// đọc PostgreSQL hỏng.
func (h *Realtime) definition(ctx context.Context, id string, version int32) (rule Rule, removed bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	var (
		mode      string
		modeSince time.Time
		source    *string
	)
	switch err := h.db.QueryRow(ctx, realtimeDefinition, id, version).Scan(&mode, &modeSince, &removed, &source); {
	case errors.Is(err, pgx.ErrNoRows):
		return Rule{ID: id, Version: version, Broken: errNotRealtime}, false, nil
	case err != nil:
		return Rule{}, false, fmt.Errorf("read rule definition: %w", err)
	case removed:
		return Rule{}, true, nil
	case source == nil:
		return Rule{ID: id, Version: version, Broken: errNotRealtime}, false, nil
	}
	key := id + "@" + strconv.Itoa(int(version))
	rule, ok := h.revisions[key]
	if !ok {
		rule = compile(Stored{ID: id, Version: version, Source: *source})
		if rule.Broken == nil && !rule.Realtime {
			rule.Broken = errNotRealtime
		}
		if len(h.revisions) >= maxRevisions {
			clear(h.revisions)
		}
		h.revisions[key] = rule
	}
	rule.Mode, rule.ModeSince = Mode(mode), modeSince
	return rule, false, nil
}

// instantSignals đổi các lần khớp của luật r thành tín hiệu: thực thể, ngoại lệ đang chặn và khoảng gộp chứa giờ của sự
// kiện. r.except đã được biên dịch.
func instantSignals(r Rule, matches []Match) []Signal {
	out := make([]Signal, len(matches))
	for i, m := range matches {
		entity, empty := eventEntity(r.entity, m.Row)
		start := alignDown(m.Row.Time, r.Window)
		out[i] = Signal{
			RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, Entity: entity,
			WindowStart: start, WindowEnd: start.Add(r.Window), At: m.Row.Time, Count: 1,
			Origin: []string{m.Row.Values[query.FieldSourceID]}, Exception: r.blockedBy(m.Row, entity),
			Event: m.Event, EmptyEntity: empty, Lookups: m.Lookups, FeedHits: m.FeedHits,
		}
	}
	return out
}

// alignDown trả đầu khoảng rộng width chứa t, canh theo epoch bằng mili giây như cửa sổ của luật theo lịch.
func alignDown(t time.Time, width time.Duration) time.Time {
	ms, size := t.UnixMilli(), width.Milliseconds()
	rem := ms % size
	if rem < 0 { // trước 1970: % của Go mang dấu của số bị chia
		rem += size
	}
	return time.UnixMilli(ms - rem).UTC()
}

// CommitMatched ghi trong một giao dịch những gì các tín hiệu của một luật tức thời đổi ở PostgreSQL: dấu đã ghi, số lần
// ngoại lệ chặn, số khớp của luật, cảnh báo và tin về nó. signals phải đã bền ở events.norm. Chỉ tín hiệu ghi lần đầu
// được cộng vào cảnh báo, nên gọi lại với cùng tập, kể cả sau khi không biết COMMIT đã vào chưa, không đổi gì (INV-05).
//
// Khoá dòng rule_state của luật trước mọi thứ: hai bản jobs cầm hai partition có thể cùng nhận sự kiện của một thực
// thể, và không có khoá thì mỗi bản mở một cảnh báo.
func (s *PostgresState) CommitMatched(ctx context.Context, r Rule, signals []Signal) (Written, error) {
	var w Written
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, createRealtimeState, r.ID, r.Version); err != nil {
			return fmt.Errorf("create rule state: %w", err)
		}
		if _, err := tx.Exec(ctx, lockState, r.ID); err != nil {
			return fmt.Errorf("lock rule state: %w", err)
		}
		fresh, suppressed, err := saveSignals(ctx, tx, signals)
		if err != nil || len(fresh) == 0 {
			return err
		}
		w.Signals, w.Suppressed = len(fresh), suppressed
		empty := 0
		for _, sig := range signals {
			if sig.EmptyEntity && fresh[sig.ID] {
				empty++
			}
		}
		if _, err := tx.Exec(ctx, countMatches, r.ID, w.Signals, empty); err != nil {
			return fmt.Errorf("count rule matches: %w", err)
		}
		firings := alerting(r, matchedFirings(r, signals, fresh)) // chỉ chế độ cảnh báo, bỏ lần bị chặn
		alert.SortByWindow(firings)
		return s.record(ctx, tx, firings, &w)
	})
	if err != nil {
		return Written{}, err
	}
	return w, nil
}

// matchedFirings gom những tín hiệu mới (fresh) của một luật tức thời thành lần khớp theo (thực thể, khoảng gộp), mỗi
// lần mang số sự kiện của riêng phần mới (alert.Firing.Additive). Như ở luật khớp từng sự kiện theo lịch, số đếm gồm cả
// sự kiện bị ngoại lệ chặn, và lần khớp chỉ bị coi là chặn khi mọi sự kiện của nó bị chặn. Khác một chỗ: "mọi" ở đây
// là trong phần mới của lô này, không phải cả cửa sổ.
func matchedFirings(r Rule, signals []Signal, fresh map[ids.SignalID]bool) []alert.Firing {
	index := map[slot]int{}
	var out []alert.Firing
	for _, sig := range signals {
		if !fresh[sig.ID] {
			continue
		}
		key := slotOf(sig.Entity, sig.WindowStart)
		i, ok := index[key]
		if !ok {
			i = len(out)
			index[key] = i
			out = append(out, alert.Firing{
				RuleID: r.ID, RuleVersion: r.Version, RuleName: r.Name, Severity: r.Severity, RuleQuery: r.Query,
				RuleAuthor: r.Author, RuleReference: r.Reference,
				Entity: sig.Entity, Cooldown: r.Cooldown, WindowStart: sig.WindowStart, WindowEnd: sig.WindowEnd,
				FirstEventTime: sig.At, LastEventTime: sig.At, Exception: sig.Exception, Additive: true,
			})
		}
		f := &out[i]
		f.EventCount++
		if sig.At.Before(f.FirstEventTime) {
			f.FirstEventTime = sig.At
		}
		if sig.At.After(f.LastEventTime) {
			f.LastEventTime = sig.At
		}
		f.SourceIDs = append(f.SourceIDs, sig.Origin...)
		if sig.Exception == uuid.Nil {
			f.Exception = uuid.Nil
		}
	}
	for i := range out {
		slices.Sort(out[i].SourceIDs)
		out[i].SourceIDs = slices.Compact(out[i].SourceIDs)
	}
	return out
}
