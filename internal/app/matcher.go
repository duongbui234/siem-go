package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/sink/row"
	"github.com/duongbui234/siem-go/internal/snapshot"
)

// Target matcher và hai bản chụp của nó: luật tức thời (LLD 12 mục 3.3) và bảng tra mà các luật đó đọc (mục 3.10.4).
// app là gói duy nhất biết cả detect, lookup, snapshot lẫn match, nên phần đổi luật của bảng thành luật để khớp nằm ở
// đây.

// ruleProbe là tên phần của /readyz nói về bản chụp luật.
const ruleProbe = "rules"

// ruleLoader nối câu đọc của detect vào snapshot.Loader. Một Holder gọi nó từ một goroutine.
type ruleLoader struct{ db detect.ReadDB }

// Meta thực hiện snapshot.Loader.
func (l ruleLoader) Meta(ctx context.Context) (snapshot.Meta, error) {
	rev, err := detect.ReadRuleRevision(ctx, l.db)
	return ruleMeta(rev), err
}

// Load thực hiện snapshot.Loader.
func (l ruleLoader) Load(ctx context.Context) (detect.RealtimeTable, snapshot.Meta, error) {
	table, rev, err := detect.ReadRealtimeTable(ctx, l.db)
	return table, ruleMeta(rev), err
}

// ruleMeta đổi phiên bản của bảng luật sang kiểu mà Holder đọc.
func ruleMeta(r detect.RuleRevision) snapshot.Meta {
	return snapshot.Meta{Install: r.Install, Version: r.Version, Confirmed: r.Confirmed}
}

// ruleSizes là cỡ mà Holder kiểm trần và kiểm teo: số dòng của cả bảng luật. Không phải số luật tức thời đang bật,
// vì tắt nửa số luật là việc bình thường mà bản chụp teo quá nửa thì bị từ chối. Bản cài chưa có luật nào cũng nhận.
func ruleSizes(t detect.RealtimeTable) []snapshot.Size {
	return []snapshot.Size{{Name: "rules", N: t.Total, Max: detect.MaxRuleRows, MayBeEmpty: true}}
}

// ruleSnapshot là hai bản chụp của matcher, luật tức thời và bảng tra, cùng pool chúng đọc qua.
type ruleSnapshot struct {
	holder  *snapshot.Holder[detect.RealtimeTable]
	lookups *snapshot.Holder[lookup.Image]
	pool    *pgxpool.Pool
}

// openRuleSnapshot dựng hai bản chụp và đọc ngay tệp trên đĩa nếu có. Không kết nối PostgreSQL, nên PostgreSQL chết
// không chặn matcher khởi động. Thiếu state_dir hay postgres.dsn, hay DSN hỏng, là *UsageError. Kết nối chỉ chạy
// giao dịch đọc (ADR-0022): matcher đọc log do người ngoài viết, nên không được cầm đường ghi vào PostgreSQL. Người
// gọi gọi close khi xong.
func openRuleSnapshot(ctx context.Context, cfg config.Config, dial func(ctx context.Context, network, addr string) (net.Conn, error),
	log *slog.Logger, reg prometheus.Registerer,
) (*ruleSnapshot, error) {
	if err := snapshotConfig(cfg, "the rule snapshot", "the rules are read from it"); err != nil {
		return nil, err
	}
	pool, err := pgdb.NewPool(ctx, cfg.Postgres.DSN, pgdb.MaxConns(1), pgdb.ReadOnly(), pgdb.Dialer(dial))
	if err != nil {
		return nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	s := &ruleSnapshot{pool: pool}
	s.holder, err = snapshot.New(snapshot.Config[detect.RealtimeTable]{
		Name: "rules", Dir: cfg.StateDir, Install: cfg.Install.UUID(), Loader: ruleLoader{db: pool}, Sizes: ruleSizes,
	}, log, reg)
	if err != nil {
		s.close()
		return nil, err
	}
	shipped, err := shippedLookups()
	if err != nil {
		s.close()
		return nil, err
	}
	s.lookups, err = snapshot.New(snapshot.Config[lookup.Image]{
		Name: "lookups", Dir: cfg.StateDir, Install: cfg.Install.UUID(),
		Loader: &lookupLoader{store: lookup.NewStore(pool, shipped)}, Sizes: lookupSizes,
	}, log, reg)
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// watch trả hàm chạy hai vòng làm mới và đưa Ready của cả hai lên probe, tới khi ctx huỷ. Lỗi trả về khi PostgreSQL
// thuộc bản cài khác: khi đó cả tiến trình tắt. Một vòng trả lỗi thì vòng kia bị huỷ, và hàm chờ cả hai trước khi về.
func (s *ruleSnapshot) watch(probe *health.Probe) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		done := make(chan error, 2)
		go func() { done <- s.holder.Run(ctx) }()
		go func() { done <- s.lookups.Run(ctx) }()
		ticker := time.NewTicker(readyPoll)
		defer ticker.Stop()
		for {
			probe.SetReady(s.holder.Ready() && s.lookups.Ready())
			select {
			case err := <-done:
				stop()
				return errors.Join(err, <-done)
			case <-ticker.C:
			}
		}
	}
}

// close đóng pool, chờ nhiều nhất closeGrace.
func (s *ruleSnapshot) close() {
	closed := make(chan struct{})
	go func() {
		s.pool.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(closeGrace):
	}
}

// ruleSet dựng match.Set từ hai bản chụp đang giữ, nhớ luật đã biên dịch và bảng đã dựng. Cài match.Rules. Chỉ goroutine
// khớp của matcher gọi Current, nên không có khoá.
type ruleSet struct {
	holder  *snapshot.Holder[detect.RealtimeTable]
	lookups *snapshot.Holder[lookup.Image]
	feeds   []match.FeedTable // bảng danh sách tải, để tín hiệu chép dòng đã khớp
	log     *slog.Logger

	from     *detect.RealtimeTable // hai bản chụp đã dựng set
	image    *lookup.Image
	set      *match.Set
	compiled map[string]*match.Rule // khoá "mã@bản"; nil là bản không biên dịch được. Câu chưa gắn bảng
	tables   boundTables            // bảng đã dựng cho các luật đang chạy
	identity string                 // các "mã@bản" và bản bảng của set, để bản chụp đọc lại mà không đổi gì thì giữ set cũ
}

// newRuleSet dựng ruleSet đọc bản chụp của s. feeds là các bảng danh sách tải (feedTables).
func newRuleSet(s *ruleSnapshot, feeds []match.FeedTable, log *slog.Logger) *ruleSet {
	return &ruleSet{holder: s.holder, lookups: s.lookups, feeds: feeds, log: log}
}

// Loaded thực hiện match.Rules: đóng khi có cả luật lẫn bảng tra. Khớp khi mới có luật thì luật dùng bảng bị bỏ, và
// những sự kiện đó đi qua mà không quay lại.
func (s *ruleSet) Loaded() <-chan struct{} {
	ready := make(chan struct{})
	go func() {
		<-s.holder.Loaded()
		<-s.lookups.Loaded()
		close(ready)
	}()
	return ready
}

// Current thực hiện match.Rules. Bản chụp được đọc lại mỗi phút dù không đổi, nên chỉ biên dịch luật chưa gặp, chỉ dựng
// bảng đã đổi, và chỉ dựng Set mới khi danh sách "mã@bản" cùng bản của các bảng đổi: hai nghìn luật biên dịch mỗi phút
// là phí. Nạp một bảng làm set đổi ở ranh giới lô, nên một lô khớp bằng đúng một bản của mỗi bảng.
func (s *ruleSet) Current() *match.Set {
	table, _, ok := s.holder.Get()
	image, _, loaded := s.lookups.Get()
	if !ok || !loaded {
		return nil
	}
	if table == s.from && image == s.image {
		return s.set
	}
	s.from, s.image = table, image
	rules, compiled, identity := compileRealtime(table.Rules, s.compiled, s.feeds, s.log)
	s.compiled = compiled
	rules, s.tables, identity = bindRules(rules, image, s.tables, identity, s.log)
	if s.set == nil || identity != s.identity {
		s.set, s.identity = match.NewSet(rules), identity
	}
	return s.set
}

// bindRules gắn các luật tra bảng vào bản chụp image. Trả các luật khớp được, các bảng đã dựng cho chúng, và identity
// đã thêm bản của từng bảng. Luật không gắn được (bảng không có, hay bản đang chạy mất một cột) bị bỏ riêng nó, với một
// dòng log mang mã luật; jobs gắn thử cùng phép đó và ghi lỗi của luật vào sức khoẻ (mục 3.10.4).
func bindRules(rules []match.Rule, image *lookup.Image, have boundTables, identity string, log *slog.Logger) (
	[]match.Rule, boundTables, string,
) {
	var names []string
	for _, r := range rules {
		names = append(names, r.Plan.TableNames()...)
	}
	if len(names) == 0 {
		return rules, nil, identity
	}
	tables := decodeTables(image, names, have, log)
	out := rules[:0]
	for _, r := range rules {
		plan, err := r.Plan.Bind(tables)
		if err != nil {
			// Không kèm lỗi: nó trích tên cột lấy từ tệp luật.
			log.Warn("realtime rule cannot use its lookup tables, not matched", logging.KeyRule, r.ID, logging.KeyVersion, r.Version)
			continue
		}
		r.Plan = plan
		out = append(out, r)
	}
	var id strings.Builder
	id.WriteString(identity)
	for _, r := range out {
		for _, u := range r.Plan.TableUses() {
			// Số bản có thể lặp sau khi khôi phục PostgreSQL, nên nhận diện bằng cả băm.
			sum := tables[u.Table].Sum()
			id.WriteString(r.ID + " " + u.Table + "@" + strconv.FormatInt(u.Version, 10) + " " + hex.EncodeToString(sum[:8]) + "\n")
		}
	}
	return out, tables, id.String()
}

// compileRealtime đổi các luật của bản chụp thành luật để khớp, dùng lại bản đã biên dịch ở cache. Trả luật khớp
// được, cache mới (chỉ giữ phiên bản đang chạy, để bộ nhớ không lớn theo số lần sửa) và chuỗi nhận diện của tập.
// Luật không biên dịch được bị bỏ riêng nó: bộ chạy theo lịch của jobs ghi lỗi của nó vào sức khoẻ, ở đây chỉ một
// dòng log với mã và số bản, không kèm lỗi vì lỗi trích nội dung tệp luật.
func compileRealtime(stored []detect.Stored, cache map[string]*match.Rule, feeds []match.FeedTable, log *slog.Logger) (
	rules []match.Rule, next map[string]*match.Rule, identity string,
) {
	if len(stored) > detect.MaxRealtimeRules {
		log.Error("more realtime rules than the limit, the last ones are not matched",
			logging.KeyCount, len(stored)-detect.MaxRealtimeRules)
		stored = stored[:detect.MaxRealtimeRules]
	}
	next = make(map[string]*match.Rule, len(stored))
	var id strings.Builder
	for _, s := range stored {
		key := s.ID + "@" + strconv.Itoa(int(s.Version))
		rule, known := cache[key]
		if !known {
			if rule = compileRule(s, feeds); rule == nil {
				log.Warn("realtime rule cannot be compiled, not matched", logging.KeyRule, s.ID, logging.KeyVersion, s.Version)
			}
		}
		next[key] = rule
		if rule != nil {
			rules = append(rules, *rule)
			id.WriteString(key)
			id.WriteByte('\n')
		}
	}
	return rules, next, id.String()
}

// compileRule biên dịch một luật của bảng; nil khi phiên bản đang chạy không dùng được làm luật tức thời. Luật đọc một
// bảng của feeds thì tín hiệu của nó mang theo dòng đã khớp.
func compileRule(s detect.Stored, feeds []match.FeedTable) *match.Rule {
	r := s.Rule()
	if r.Broken != nil || !r.Realtime || r.Plan == nil || !r.Plan.PerRow() {
		return nil
	}
	names := r.Plan.TableNames()
	var copied []match.FeedTable
	for _, f := range feeds {
		if slices.Contains(names, f.Name) {
			copied = append(copied, f)
		}
	}
	return &match.Rule{
		ID: r.ID, Version: uint32(r.Version), Plan: r.Plan, //nolint:gosec // G115: version của luật luôn dương
		Audit: r.Plan.Names(query.FieldSourceID, query.AuditSource), Entity: r.EntityFields(), Copy: copied,
	}
}

// errNoRuleSnapshot là lỗi ghép target: target dùng luật mà tiến trình không mở bản chụp.
var errNoRuleSnapshot = errors.New("target needs the rule snapshot but none was opened")

// eventDecoder giải bản ghi events.norm bằng phép kiểm của event-sink, để matcher bỏ đúng những bản mà kho không
// nhận. match không import sink được (sink kéo theo storage), nên app đưa hàm này vào.
func eventDecoder(gate *install.Gate) func(*kafkax.Record) (*eventv1.NormalizedEvent, error) {
	return func(r *kafkax.Record) (*eventv1.NormalizedEvent, error) {
		decoded, err := row.Decode(r.Value, row.Position{Partition: r.Partition, Offset: r.Offset}, gate)
		if err != nil {
			return nil, err
		}
		return decoded.Event(), nil
	}
}

// newMatcher tạo target matcher từ cấu hình chung và bản chụp luật của tiến trình.
func newMatcher(_ context.Context, d Deps) (Service, error) {
	if d.rules == nil {
		return nil, errNoRuleSnapshot
	}
	feeds, err := feedTables()
	if err != nil {
		return nil, err
	}
	return match.New(match.Config{
		Kafka:      d.Kafka("matcher"),
		Install:    d.Config.Install.UUID(),
		Group:      d.Group(match.Group),
		InputTopic: d.Topics.EventsNorm,
		AlertTopic: d.Topics.Alert,
		Rules:      newRuleSet(d.rules, feeds, d.Logger),
		Decode:     eventDecoder(d.Gate("matcher")),
	}, d.Logger, d.Metrics)
}
