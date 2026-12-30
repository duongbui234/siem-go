package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là phần Kafka của đường luật tức thời trong jobs (LLD 12 mục 3.4 và 3.7): đọc topic alert, kiểm từng bản
// ghi, đưa cho detect, rồi mới commit offset. Nó nằm ở app vì chỉ app biết cả hợp đồng của topic, phép giải sự kiện
// của event-sink, cách đổi sự kiện thành dòng của matcher và detect.

// alertGroup là tên gốc của nhóm đọc topic alert. Nhiều bản jobs cùng nhóm chia nhau partition.
const alertGroup = detect.AlertGroup

const (
	// alertBatch là số bản ghi nhiều nhất của một lô (LLD 12 mục 6): rebalance bị giữ trong lúc xử lý lô.
	alertBatch = 500
	// alertCommitTimeout là hạn của một lần commit, kể cả khi đang tắt.
	alertCommitTimeout = 10 * time.Second
	alertMaxBackoff    = 10 * time.Second
)

// Lỗi của một bản ghi không dùng được. Chữ cố định, không mang gì của bản ghi (T-17).
var (
	errAlertKind   = errors.New("unknown record kind")
	errAlertDecode = errors.New("record body does not decode")
	errAlertRule   = errors.New("record names no rule version")
	errAlertHealth = errors.New("record has a state, reason or time range that does not fit together")
)

// healthStates đổi trạng thái trên dây thành của detect, kèm những lý do mỗi trạng thái được mang. Cặp ngoài bảng là bản
// ghi hỏng: lý do đi vào cột của PostgreSQL và lên trang web, nên chỉ nhận chữ trong danh sách đóng.
var healthStates = map[alertv1.RuleState]struct {
	state   detect.ReportState
	reasons []string
}{
	alertv1.RuleState_RULE_STATE_DISABLED:  {detect.RuleDisabled, []string{contract.ReasonMatcherPanic, contract.ReasonMatcherCPU}},
	alertv1.RuleState_RULE_STATE_RESUMED:   {detect.RuleResumed, []string{contract.ReasonMatcherPanic, contract.ReasonMatcherCPU}},
	alertv1.RuleState_RULE_STATE_TRUNCATED: {detect.RuleTruncated, []string{contract.ReasonRateLimit}},
	alertv1.RuleState_RULE_STATE_LOST:      {detect.RuleLost, []string{contract.ReasonEventsLost}},
}

// matchApplier đưa những gì matcher gửi tới cảnh báo và sức khoẻ luật; *detect.Realtime thoả nó.
type matchApplier interface {
	Apply(ctx context.Context, matches []detect.Match) (detect.Applied, error)
	Report(ctx context.Context, reports []detect.Report) (detect.Applied, error)
	Lost(ctx context.Context, from, to time.Time) error
}

// alertReader đọc topic alert cho jobs. Run chạy trên đúng một goroutine; close gọi sau khi Run đã trả về.
type alertReader struct {
	cons    *kafkax.Consumer
	stopLag func()
	apply   matchApplier
	// commit là cons.CommitPositions; test thay nó để dựng cảnh tiến trình chết đúng trước lúc commit.
	commit  match.CommitFunc
	gate    *install.Gate
	records *prometheus.CounterVec // siem_alert_records_total{kind,result}
	log     *slog.Logger
}

// alertReaderConfig là những gì bộ đọc topic alert cần. Mọi trường bắt buộc.
type alertReaderConfig struct {
	Kafka kafkax.Config
	// Group và Topic là tên thật, đã ghép tiền tố của bản cài.
	Group, Topic string
	Gate         *install.Gate
	Apply        matchApplier
	// Inspector đo tồn đọng của nhóm; người gọi đóng nó sau close.
	Inspector *kafkax.Inspector
	Metrics   prometheus.Registerer
	Log       *slog.Logger
}

// newAlertReader tạo bộ đọc và đăng ký số đo, gồm tồn đọng của nhóm. Chưa đọc gì: việc bắt đầu ở Run. Lỗi thì không để
// lại client nào mở.
func newAlertReader(cfg alertReaderConfig) (*alertReader, error) {
	records := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "siem_alert_records_total",
		Help: "Records read from the alert topic by jobs, by kind and result.",
	}, []string{"kind", "result"})
	if err := cfg.Metrics.Register(records); err != nil {
		return nil, fmt.Errorf("register alert metrics: %w", err)
	}
	stopLag, err := kafkax.RegisterLag(cfg.Metrics, cfg.Inspector, cfg.Group, cfg.Topic)
	if err != nil {
		return nil, err
	}
	cons, err := kafkax.NewConsumer(cfg.Kafka, cfg.Group, cfg.Topic)
	if err != nil {
		stopLag()
		return nil, err
	}
	return &alertReader{
		cons: cons, stopLag: stopLag, apply: cfg.Apply, commit: cons.CommitPositions,
		gate: cfg.Gate, records: records, log: cfg.Log,
	}, nil
}

// close rời nhóm đọc trong hạn của ctx và gỡ số đo tồn đọng. Gọi sau khi Run đã trả về.
func (r *alertReader) close(ctx context.Context) {
	r.cons.Close(ctx)
	r.stopLag()
}

// Run đọc topic alert tới khi ctx huỷ (trả nil). Mỗi lô: kiểm, đưa cho detect cho tới khi nó nhận hết, rồi commit
// offset. Chết giữa chừng thì lô được đọc lại, và detect không cộng lại tín hiệu đã ghi (INV-05).
//
// Trả lỗi khi đọc tiếp là sai: topic bị tạo lại, tiến trình khác cùng instance, hay bản ghi của bản cài khác; lô đó
// không được commit.
func (r *alertReader) Run(ctx context.Context) error {
	for {
		recs, err := r.cons.PollMax(ctx, alertBatch)
		if ctx.Err() != nil {
			return nil
		}
		if kafkax.Unusable(err) {
			return fmt.Errorf("poll alert: %w", err)
		}
		if err != nil {
			// Lỗi fetch của một partition: franz-go tự thử lại; bản ghi của partition khác vẫn phải xử lý.
			r.log.WarnContext(ctx, "poll alert", logging.KeyError, err)
		}
		if len(recs) == 0 {
			r.cons.AllowRebalance()
			continue
		}
		if err := r.handle(ctx, recs); err != nil {
			return err
		}
	}
}

// alertBatchItems là một lô đã giải: lần khớp, bản tin sức khoẻ, và những đoạn Kafka đã xoá trước khi đọc.
type alertBatchItems struct {
	matches []detect.Match
	reports []detect.Report
	lost    []kafkax.Lost
}

// handle xử lý một lô rồi commit. Trả nil kể cả khi bỏ lô lúc tắt: lô chưa commit sẽ được đọc lại. Bản ghi hỏng thì
// đếm, log và bỏ qua, để một bản ghi không chặn cả topic.
func (r *alertReader) handle(ctx context.Context, recs []*kafkax.Record) error {
	defer r.cons.AllowRebalance()
	items := alertBatchItems{matches: make([]detect.Match, 0, len(recs)), lost: r.cons.TakeLost()}
	for _, l := range items.lost {
		r.log.ErrorContext(ctx, "kafka deleted alert records before they were read", logging.KeyPartition, l.Partition,
			logging.KeyCount, l.Records)
	}
	for _, rec := range recs {
		kind, err := r.decode(rec, &items)
		if _, foreign := errors.AsType[*install.MismatchError](err); foreign {
			return fmt.Errorf("read %s partition %d offset %d: %w", rec.Topic, rec.Partition, rec.Offset, err)
		}
		if err != nil {
			r.records.WithLabelValues(kind, "invalid").Inc()
			r.log.WarnContext(ctx, "skipping an alert record that cannot be used", logging.KeyError, err,
				logging.KeyPartition, rec.Partition, logging.KeyOffset, rec.Offset)
		}
	}

	backoff := 100 * time.Millisecond
	for {
		err := r.deliver(ctx, items)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil
		}
		// Thử lại mãi: bỏ qua là mất cảnh báo trong im lặng. Đứng lâu thì thấy ở tồn đọng của nhóm (TD-89).
		r.log.ErrorContext(ctx, "apply the alert batch, retrying", logging.KeyError, err,
			logging.KeyCount, len(recs), logging.KeyRetryIn, backoff)
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
		backoff = min(backoff*2, alertMaxBackoff)
	}

	// Mọi thứ đã bền nên commit được cả khi đang tắt. Commit hỏng tạm thời không mất gì: lô sau commit luôn phần này,
	// còn tiến trình khác đọc lại thì detect thấy tín hiệu đã ghi.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), alertCommitTimeout)
	defer cancel()
	switch err := r.commit(cctx, kafkax.Processed(recs)); {
	case kafkax.Unusable(err):
		return err
	case err != nil:
		r.log.WarnContext(ctx, "commit alert offsets", logging.KeyError, err, logging.KeyCount, len(recs))
	}
	return nil
}

// deliver đưa một lô cho detect và đếm kết quả khi mọi phần đã bền. Gọi lại với cùng lô không đổi gì ở PostgreSQL, nên
// hỏng ở phần sau thì làm lại cả lô.
func (r *alertReader) deliver(ctx context.Context, items alertBatchItems) error {
	for _, l := range items.lost {
		if err := r.apply.Lost(ctx, l.From, l.To); err != nil {
			return err
		}
	}
	applied, err := r.apply.Apply(ctx, items.matches)
	if err != nil {
		return err
	}
	reported, err := r.apply.Report(ctx, items.reports)
	if err != nil {
		return err
	}
	r.tally(contract.AlertKindSignal, len(items.matches), applied)
	r.tally(contract.AlertKindRuleHealth, len(items.reports), reported)
	return nil
}

// tally đếm n bản ghi loại kind theo kết quả detect trả về.
func (r *alertReader) tally(kind string, n int, applied detect.Applied) {
	r.count(kind, "unknown_rule", applied.Unknown)
	r.count(kind, "removed_rule", applied.Removed)
	r.count(kind, "ok", n-applied.Unknown-applied.Removed)
}

// count cộng n bản ghi loại kind có kết quả result; n bằng 0 thì không tạo chuỗi số đo.
func (r *alertReader) count(kind, result string, n int) {
	if n > 0 {
		r.records.WithLabelValues(kind, result).Add(float64(n))
	}
}

// decode kiểm một bản ghi của alert và thêm nó vào items. kind là nhãn số đo, lấy từ một tập đóng chứ không
// chép header, vì header là byte của bên ghi. Bên đọc không tin khoá hay thân hơn mức cần (LLD 12 mục 3.4): signal_id
// được detect tự tính lại từ mã luật và mã sự kiện, mã bản cài phải đúng, và sự kiện qua cùng phép kiểm của
// event-sink. *install.MismatchError là bản ghi của bản cài khác: người gọi phải dừng.
func (r *alertReader) decode(rec *kafkax.Record, items *alertBatchItems) (kind string, err error) {
	for _, h := range rec.Headers {
		if h.Key == contract.AlertKindHeader {
			kind = string(h.Value)
		}
	}
	switch kind {
	case contract.AlertKindSignal:
		m, err := r.decodeSignal(rec)
		if err == nil {
			items.matches = append(items.matches, m)
		}
		return contract.AlertKindSignal, err
	case contract.AlertKindRuleHealth:
		report, err := r.decodeHealth(rec)
		if err == nil {
			items.reports = append(items.reports, report)
		}
		return contract.AlertKindRuleHealth, err
	}
	return "other", errAlertKind
}

// decodeHealth kiểm một bản tin sức khoẻ: mã bản cài, mã và phiên bản luật, cặp trạng thái với lý do, và hai mốc giờ đọc
// được. Giờ sai mà lọt xuống thì ràng buộc của bảng từ chối mãi và giữ cả lô. Quãng giờ sự kiện của bản tin "bị cắt" thì
// khác: thiếu hay sai thì chỉ bỏ quãng (ADR-0055), vì bỏ cả bản tin là mất luôn khoảng hở.
func (r *alertReader) decodeHealth(rec *kafkax.Record) (detect.Report, error) {
	var msg alertv1.RuleHealth
	if err := proto.Unmarshal(rec.Value, &msg); err != nil {
		return detect.Report{}, errAlertDecode
	}
	if err := r.gate.Check(msg.GetInstallId()); err != nil {
		return detect.Report{}, err
	}
	version := msg.GetRuleVersion()
	if msg.GetRuleId() == "" || version == 0 || version > math.MaxInt32 {
		return detect.Report{}, errAlertRule
	}
	known, ok := healthStates[msg.GetState()]
	if !ok || !slices.Contains(known.reasons, msg.GetReason()) || msg.GetFrom().CheckValid() != nil || msg.GetTo().CheckValid() != nil {
		return detect.Report{}, errAlertHealth
	}
	report := detect.Report{
		RuleID: msg.GetRuleId(), Version: int32(version), State: known.state, Reason: msg.GetReason(),
		From: msg.GetFrom().AsTime(), To: msg.GetTo().AsTime(), Dropped: msg.GetDropped(),
	}
	// CheckValid trả lỗi cho cả trường vắng (bản matcher cũ).
	first, last := msg.GetEventFrom(), msg.GetEventTo()
	if known.state == detect.RuleTruncated && first.CheckValid() == nil && last.CheckValid() == nil && !last.AsTime().Before(first.AsTime()) {
		report.EventFrom, report.EventTo = first.AsTime(), last.AsTime()
	}
	return report, nil
}

// decodeSignal kiểm một tín hiệu và đổi nó thành một lần khớp.
func (r *alertReader) decodeSignal(rec *kafkax.Record) (detect.Match, error) {
	var msg alertv1.Signal
	if err := proto.Unmarshal(rec.Value, &msg); err != nil {
		return detect.Match{}, errAlertDecode
	}
	if err := r.gate.Check(msg.GetInstallId()); err != nil {
		return detect.Match{}, err
	}
	version := msg.GetRuleVersion()
	if msg.GetRuleId() == "" || version == 0 || version > math.MaxInt32 {
		return detect.Match{}, errAlertRule
	}
	ev, err := eventDecoder(r.gate)(&kafkax.Record{Value: msg.GetEvent(), Partition: rec.Partition, Offset: rec.Offset})
	if err != nil {
		return detect.Match{}, err
	}
	row := &query.Row{}
	match.EventRow(row, ev)
	return detect.Match{
		RuleID: msg.GetRuleId(), Version: int32(version), Event: ids.EventID(ev.GetEventId()), Row: row,
		Lookups: decodeLookups(msg.GetLookups()), FeedHits: decodeFeedHits(msg.GetFeedHits()),
	}, nil
}

// decodeLookups đổi các bảng tra ghi trong một tín hiệu. Mục sai dạng bị bỏ, không làm hỏng tín hiệu: đây chỉ là ghi chú
// đi kèm, mất một cảnh báo vì nó là mất âm thầm (INV-06). Luật tra nhiều nhất bốn bảng nên đọc tối đa bốn mục.
func decodeLookups(uses []*alertv1.LookupUse) []query.TableUse {
	var out []query.TableUse
	for _, u := range uses[:min(len(uses), query.MaxLookups)] {
		v := u.GetVersion()
		if !query.ValidTableName(u.GetTable()) || v > math.MaxInt64 {
			continue
		}
		out = append(out, query.TableUse{Table: u.GetTable(), Version: int64(v)})
	}
	return out
}

// Trần của một chữ trong một dòng danh sách tải đi cùng tín hiệu: khoá là một dải, sources là vài tên danh sách.
const (
	maxFeedHitKey     = 64
	maxFeedHitSources = 512
)

// decodeFeedHits đổi các dòng danh sách tải của một tín hiệu. Mục sai dạng bị bỏ, không làm hỏng tín hiệu, như
// decodeLookups: mất một cảnh báo vì một ghi chú đi kèm là mất âm thầm (INV-06). Chữ được kiểm dù do matcher ghi: chúng
// đi vào sự kiện mà người trực đọc.
func decodeFeedHits(hits []*alertv1.FeedHit) []detect.FeedHit {
	var out []detect.FeedHit
	for _, h := range hits[:min(len(hits), query.MaxLookups)] {
		key, sources, added := h.GetKey(), h.GetSources(), h.GetAdded()
		if !query.ValidTableName(h.GetTable()) || len(key) > maxFeedHitKey || len(sources) > maxFeedHitSources {
			continue
		}
		if _, err := netip.ParsePrefix(key); err != nil {
			if _, err := netip.ParseAddr(key); err != nil {
				continue
			}
		}
		if strings.ContainsFunc(sources, func(r rune) bool { return r != ',' && r != '_' && (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
			sources = ""
		}
		if _, err := time.Parse(time.DateOnly, added); err != nil {
			added = ""
		}
		out = append(out, detect.FeedHit{Table: h.GetTable(), Key: key, Sources: sources, Added: added})
	}
	return out
}
