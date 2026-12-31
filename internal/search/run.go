package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
)

// claimLock là khoá advisory mà việc nhận và đặt câu xếp hàng ở đó, trên mọi tiến trình: "siem" "srch".
const claimLock int64 = 0x7369656d_73726368

const (
	// outageAfter là lúc PostgreSQL im quá lâu: từ đó là một dòng ERROR, một lần cho mỗi sự cố.
	outageAfter = 5 * time.Minute
	// claimEvery là nhịp vòng nhận tự hỏi kho, cho câu đặt ở bản api khác.
	claimEvery = time.Second
	// writeTimeout là hạn ghi kết quả. Ghi dùng context không bị huỷ theo lúc tắt, để kết quả đã tính không bị bỏ.
	writeTimeout = 10 * time.Second
	// busyWait là khoảng chờ trước khi gửi lại khi kho đang chạy quá số câu.
	busyWait = 500 * time.Millisecond
)

// Hai lý do làm một lần chạy bỏ dở câu của nó, đặt làm "cause" của context đang chạy.
var (
	// errLeaseLost là quyền chạy không còn chắc là của lần này: không ghi gì nữa.
	errLeaseLost = errors.New("search: the lease is no longer ours")
	// errCancelRequested là người dùng đã huỷ.
	errCancelRequested = errors.New("search: canceled by a user")
)

// claimSQL nhận câu chờ lâu nhất của một người chưa chạy đủ số câu, và cấp quyền chạy. SKIP LOCKED để hai bản api
// không chờ nhau trên cùng một dòng.
const claimSQL = `UPDATE siem.searches SET state = 'running', lease = $1, lease_until = now() + $3::interval,
    attempts = attempts + 1, started_at = coalesce(started_at, now())
WHERE search_id = (
    SELECT q.search_id FROM siem.searches q
    WHERE q.state = 'queued'
      AND (SELECT count(*) FROM siem.searches r WHERE r.state = 'running' AND r.user_id = q.user_id) < $2
    ORDER BY q.created_at, q.search_id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING search_id, user_id, key_id, query, earliest, latest, created_at, kind, params`

// running là một câu đang chạy mà tiến trình này giữ quyền. Đây là trạng thái "running" viết thành kiểu: chỉ claim
// dựng ra nó, và chỉ nó có finish, fail, release, nên câu đang chờ hay đã xong không có đường nào để ghi kết cục. Kiểu
// không chặn được việc gọi hai lần trên cùng một giá trị; điều kiện "state = 'running' AND lease" trong mỗi câu SQL
// chặn việc đó, và chặn cả một tiến trình đã mất quyền.
type running struct {
	s                *Service
	id, lease, user  uuid.UUID
	key              *uuid.UUID
	query            string
	earliest, latest time.Time
	created          time.Time // lúc đặt: now() của câu, giống nhau ở mọi lần chạy lại
	kind             string
	params           []byte    // phần việc của lần thử luật; nil với câu thường
	start            time.Time // ngay trước khi nhận: cho số đo thời gian chạy, và là mốc đầu của quyền chạy
}

// claim nhận một câu; ok = false khi không có câu nào nhận được.
func (s *Service) claim(ctx context.Context) (r running, ok bool, err error) {
	r = running{s: s, lease: uuid.New(), start: time.Now()}
	err = pgdb.Transact(ctx, s.cfg.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", claimLock); err != nil {
			return err
		}
		return tx.QueryRow(ctx, claimSQL, r.lease, s.cfg.Limits.PerUser, s.cfg.Limits.Lease).Scan(&r.id, &r.user, &r.key, &r.query, &r.earliest, &r.latest, &r.created, &r.kind, &r.params)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return running{}, false, nil
	case err != nil:
		return running{}, false, fmt.Errorf("claim a search: %w", err)
	}
	return r, true, nil
}

// Run nhận và chạy câu tìm tới khi ctx bị huỷ, không quá Limits.Running câu cùng lúc, và dọn theo nhịp
// Limits.SweepEvery. Tắt: các câu đang chạy bị huỷ và trả về hàng chờ, không tính là một lần chạy hỏng; Run chờ chúng
// xong rồi mới trả nil. Lỗi kho chỉ ghi log và thử lại ở nhịp sau: câu tìm không được làm cả api ngừng.
func (s *Service) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, s.cfg.Limits.Running)
	ticker := time.NewTicker(claimEvery)
	defer ticker.Stop()
	sweeper := time.NewTicker(s.cfg.Limits.SweepEvery)
	defer sweeper.Stop()
	// Dọn ngay khi vào: câu mà tiến trình trước để lại đang chiếm chỗ của người đặt nó.
	s.tidy(ctx)
	for {
		s.fill(ctx, &wg, slots)
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-ticker.C:
			s.countQueue(ctx)
		case <-sweeper.C:
			s.tidy(ctx)
		}
	}
}

// tidy chạy một lượt dọn và chỉ ghi log khi hỏng.
func (s *Service) tidy(ctx context.Context) {
	if err := s.sweep(ctx); err != nil && ctx.Err() == nil {
		s.tidyFailed(ctx, err)
	}
}

// tidyFailed ghi log một lượt dọn hỏng. Lượt dọn chạy thưa, nên mỗi lần hỏng một dòng: WARN khi kho tạm không trả lời,
// ERROR khi là lỗi không tự hết (thiếu quyền, lược đồ lệch) và cần người xử lý.
func (s *Service) tidyFailed(ctx context.Context, err error) {
	level := slog.LevelError
	if errclass.Of(err) == errclass.Transient {
		level = slog.LevelWarn
	}
	s.cfg.Log.Log(ctx, level, "tidying up searches failed", logging.KeyError, err)
}

// stored ghi log việc PostgreSQL có trả lời vòng nhận hay không, theo sự cố chứ không theo từng lần (quy-tac-code mục 4):
// mỗi lần hỏng là WARN, sự cố dài quá outageAfter là đúng một ERROR, hết sự cố là một INFO. Gọi sau mỗi lần nhận câu,
// err nil khi kho đã trả lời.
func (s *Service) stored(ctx context.Context, err error) {
	if err == nil {
		if o, was := s.outage.Recovered(time.Now()); was {
			s.cfg.Log.InfoContext(ctx, "search store is back", logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
		}
		return
	}
	o := s.outage.Failed(time.Now())
	log := s.cfg.Log.With(logging.KeyError, err, logging.KeyCount, o.Failures, logging.KeyDuration, o.Duration)
	if o.Prolonged {
		log.ErrorContext(ctx, "search store unavailable for too long, queued searches are not running")
		return
	}
	log.WarnContext(ctx, "claiming a search failed, retrying")
}

// countQueue đặt số đo độ dài hàng chờ của cả bản cài. Không đếm được thì giữ số cũ: kho chết đã lộ ở log của vòng nhận.
func (s *Service) countQueue(ctx context.Context) {
	var n int
	if err := s.cfg.DB.QueryRow(ctx, "SELECT count(*) FROM siem.searches WHERE state = 'queued'").Scan(&n); err == nil {
		s.m.waiting.Set(float64(n))
	}
}

// fill nhận câu cho tới khi hết chỗ chạy hay hết câu nhận được.
func (s *Service) fill(ctx context.Context, wg *sync.WaitGroup, slots chan struct{}) {
	for ctx.Err() == nil {
		select {
		case slots <- struct{}{}:
		default:
			return
		}
		r, ok, err := s.claim(ctx)
		if ctx.Err() == nil { // đang tắt thì lỗi không phải của kho
			s.stored(ctx, err)
		}
		if !ok {
			<-slots
			return
		}
		s.m.running.Inc()
		wg.Go(func() {
			defer func() {
				s.m.running.Dec()
				<-slots
				s.poke() // chỗ vừa trống, và người này có thể còn câu chờ
			}()
			s.execute(ctx, r)
		})
	}
}

// execute chạy một câu đã nhận và ghi kết cục của nó. Mọi đường ra đều ghi trạng thái hoặc trả câu về hàng chờ; ghi
// không được thì quyền chạy tự hết hạn và lượt dọn của một bản khác thu nó lại.
func (s *Service) execute(ctx context.Context, r running) {
	var read, total atomic.Uint64
	// held sống chừng nào lần chạy này còn nên chạy: keepAlive huỷ nó, kèm lý do, khi có lời huỷ hay quyền đã mất. Gia
	// hạn bắt đầu ngay, nên một PostgreSQL treo ở bước tra quyền cũng không giữ chỗ chạy quá hạn quyền.
	held, abandon := context.WithCancelCause(ctx)
	var beat sync.WaitGroup
	beat.Go(func() { r.keepAlive(held, abandon, &read, &total) })
	out := s.attempt(held, r, &read, &total)
	// Ngừng gia hạn trước khi ghi kết cục, để một lần gia hạn muộn không đè lên nó. abandon(nil) không đổi lý do đã có.
	abandon(nil)
	beat.Wait()
	cause := context.Cause(held)
	switch {
	case errors.Is(cause, errCancelRequested):
		r.cancelled(ctx, read.Load(), total.Load())
	case errors.Is(cause, errLeaseLost):
		s.cfg.Log.WarnContext(ctx, "search abandoned: the lease was lost", logging.KeySearchID, r.id)
	case out.retry, out.code != "" && ctx.Err() != nil: // chưa chạy được, hay bị cắt ngang vì tắt
		r.release(ctx)
	case out.code != "":
		r.fail(ctx, out.code, out.detail, read.Load(), total.Load())
	default:
		r.finish(ctx, out.table, read.Load(), total.Load()) // kể cả khi đang tắt: kết quả đã tính không bị bỏ
	}
}

// outcome là điều một lần chạy thu được, chưa ghi vào đâu. code rỗng và retry false là chạy xong, kết quả ở table.
type outcome struct {
	table        query.Table
	code, detail string // khác rỗng: câu hỏng, với mã và câu nói cho người đặt
	retry        bool   // chưa chạy được vì PostgreSQL chưa trả lời: trả câu về hàng chờ
}

// attempt tra quyền lúc này của người đặt, ghi phạm vi sẽ đọc, rồi chạy câu trên kho, cộng tiến độ vào read và total.
// Không ghi kết cục nào: execute làm việc đó, vì chỉ nó biết ctx bị huỷ vì lẽ gì.
func (s *Service) attempt(ctx context.Context, r running, read, total *atomic.Uint64) outcome {
	key := uuid.Nil
	if r.key != nil {
		key = *r.key
	}
	owner, err := s.cfg.Owners.Current(ctx, r.user, key)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "reading the owner of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		return outcome{retry: true}
	}
	if !owner.Allows(auth.EventsSearch) {
		return outcome{code: CodeAccessLost, detail: "The owner of this search may no longer search events"}
	}
	sources, ids, readsAudit := scopeOf(owner)
	if err := r.setScope(ctx, ids, readsAudit); err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "recording the scope of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		return outcome{retry: true}
	}
	if r.kind == KindBacktest {
		return s.backtest(ctx, r, owner, sources, read, total)
	}
	plan, err := query.Compile(r.query)
	if err != nil {
		// Đã biên dịch được lúc đặt; chỉ xảy ra khi bản api này cũ hơn bản đã nhận câu.
		return outcome{code: CodeInternal, detail: "This version of siem-go cannot read the query"}
	}
	if names := plan.TableNames(); len(names) > 0 {
		var failed *outcome
		if plan, failed = s.bindTables(ctx, r, owner, plan, names); failed != nil {
			return *failed
		}
	}
	plan = plan.At(r.created, localtime.Zone(owner.TimeZone))
	qctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.Timeout)
	defer cancel()
	if s.cfg.Progress != nil {
		qctx = s.cfg.Progress(qctx, func(rows, all uint64) { read.Add(rows); total.Add(all) })
	}
	table, err := Reader{Store: s.cfg.Store, Limits: s.cfg.Limits}.run(qctx, plan, query.TimeRange{From: r.earliest, To: r.latest}, sources)
	return s.outcomeOf(ctx, qctx, r, table, err)
}

// bindTables gắn câu plan với các bảng tra names của lúc chạy và ghi số bản của chúng vào dòng của câu, trước khi đọc:
// quyền xem luật được tra lại như mọi quyền khác (T-82). Trả outcome khác nil khi câu dừng ở đây; lỗi đọc bảng hay ghi
// PostgreSQL thì câu quay lại hàng chờ.
func (s *Service) bindTables(ctx context.Context, r running, owner auth.Principal, plan *query.Plan, names []string) (*query.Plan, *outcome) {
	if !owner.Allows(auth.RulesRead) {
		return nil, &outcome{code: CodeAccessLost, detail: "The owner of this search may no longer read lookup tables"}
	}
	if s.cfg.Tables == nil {
		return nil, &outcome{code: CodeInternal, detail: "This version of siem-go cannot read lookup tables"}
	}
	tables, err := s.cfg.Tables(ctx, names)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "reading the lookup tables of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		return nil, &outcome{retry: true}
	}
	bound, err := plan.Bind(tables)
	if err != nil {
		// Đã gắn được lúc đặt: từ đó tới giờ bảng được nạp lại và mất một cột.
		return nil, &outcome{code: CodeInternal, detail: err.Error()}
	}
	raw, err := json.Marshal(params{Lookups: bound.TableUses(), Warnings: bound.Warnings})
	if err == nil {
		_, err = s.cfg.DB.Exec(ctx, "UPDATE siem.searches SET params = $3 WHERE search_id = $1 AND lease = $2", r.id, r.lease, raw)
	}
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "recording the lookup tables of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		return nil, &outcome{retry: true}
	}
	return bound, nil
}

// outcomeOf đổi kết quả của một lần chạy trên kho thành outcome. qctx là context có hạn của lần chạy đó, để hết hạn
// được phân loại đúng.
func (s *Service) outcomeOf(ctx, qctx context.Context, r running, table query.Table, err error) outcome {
	if err == nil {
		return outcome{table: table}
	}
	code, detail := classify(qctx, err)
	if code == CodeInternal && ctx.Err() == nil {
		s.cfg.Log.ErrorContext(ctx, "search failed", logging.KeySearchID, r.id, logging.KeyError, err)
	}
	return outcome{code: code, detail: detail}
}

// renewSQL kéo dài quyền chạy, ghi tiến độ, và mang lời huỷ về. Không trả dòng nào là quyền đã mất.
const renewSQL = `UPDATE siem.searches SET lease_until = now() + $3::interval, rows_read = $4, rows_total = $5
WHERE search_id = $1 AND lease = $2 AND state = 'running' RETURNING cancel_requested`

// keepAlive gia hạn quyền chạy mỗi Limits.Renew cho tới khi ctx xong. Nó gọi abandon rồi về khi người dùng huỷ
// (errCancelRequested), khi quyền đã sang tay khác, hay khi cả một hạn quyền trôi qua mà không gia hạn được
// (errLeaseLost): lúc đó kho có thể đã cho bản khác nhận câu, nên chạy tiếp chỉ tốn tài nguyên.
//
// Mốc "còn quyền" lấy từ TRƯỚC lần gửi thành công gần nhất, theo đồng hồ đơn điệu của tiến trình: nó không bao giờ
// muộn hơn lease_until mà PostgreSQL ghi, dù đồng hồ hai máy lệch nhau.
func (r running) keepAlive(ctx context.Context, abandon context.CancelCauseFunc, read, total *atomic.Uint64) {
	s := r.s
	lease := s.cfg.Limits.Lease
	ticker := time.NewTicker(s.cfg.Limits.Renew)
	defer ticker.Stop()
	held := r.start
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		asked := time.Now()
		// Một PostgreSQL treo (không từ chối) không được giữ lần gia hạn quá hạn của quyền.
		rctx, cancel := context.WithDeadline(ctx, held.Add(lease))
		var requested bool
		err := s.cfg.DB.QueryRow(rctx, renewSQL, r.id, r.lease, lease, int64(read.Load()), int64(total.Load())).Scan(&requested) //nolint:gosec // G115: số dòng không tới 2^63
		cancel()
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			abandon(errLeaseLost)
			return
		case err != nil && ctx.Err() != nil:
			return
		case err != nil && time.Since(held) >= lease:
			abandon(errLeaseLost)
			return
		case err != nil:
			s.cfg.Log.WarnContext(ctx, "renewing the lease of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		case requested:
			abandon(errCancelRequested)
			return
		default:
			held = asked
		}
	}
}

// scopeOf đổi quyền của người đặt thành tập nguồn được đọc, và thành thứ ghi lại trên câu: ids nil là mọi nguồn.
// Nguồn nhật ký kiểm toán chỉ đọc được khi có audit.read; p.Scope đã bỏ nó với người không có, còn ở đây quyền được
// hỏi lại lần nữa vì câu tìm là đường đọc rộng nhất.
func scopeOf(p auth.Principal) (sources query.Sources, ids []string, readsAudit bool) {
	readsAudit = p.Allows(auth.AuditRead)
	if p.Scope.All() {
		if readsAudit {
			return query.AllSources(), nil, true
		}
		return query.AllSources(query.AuditSource), nil, false
	}
	ids = p.Scope.Sources()
	if !readsAudit {
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == query.AuditSource })
	}
	return query.OnlySources(ids), ids, readsAudit && slices.Contains(ids, query.AuditSource)
}

// SourcesOf trả tập nguồn p được đọc, đúng như một câu tìm của p. Trang khác nói về dữ liệu (độ phủ, hồ sơ) lọc bằng nó,
// để không trang nào rộng hơn ô tìm.
func SourcesOf(p auth.Principal) query.Sources {
	sources, _, _ := scopeOf(p)
	return sources
}

// classify đổi lỗi của một lần chạy thành mã lỗi và câu nói với người đặt. Câu nói không mang dữ liệu nào của kho.
func classify(ctx context.Context, err error) (code, detail string) {
	if le, ok := errors.AsType[*query.LimitError](err); ok {
		switch le.Limit {
		case query.LimitRows:
			return CodeLimitRows, "Too many events to aggregate: narrow the time range or add filters"
		case query.LimitMemory:
			return CodeLimitMemory, "The search needs more memory than allowed: narrow the time range or add filters"
		case query.LimitGroups:
			return CodeLimitGroups, "The result was cut at the group or value limit, so it cannot be ranked or pivoted: add filters, group by fewer fields, or use top"
		case query.LimitBuckets:
			return CodeLimitBuckets, "The chart has more than 10000 time buckets: use a larger span or a shorter time range"
		}
		return CodeLimitTime, "The search took longer than allowed: narrow the time range or add filters"
	}
	switch {
	case errors.Is(err, query.ErrNeedAllSources):
		// Lúc đặt đã kiểm (checkSeen), nên tới đây là phạm vi của người đặt vừa hẹp lại.
		return CodeAccessLost, "lookup first_seen_… needs permission to read every log source"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return CodeLimitTime, "The search took longer than allowed: narrow the time range or add filters"
	case errclass.Of(err) == errclass.Transient || errors.Is(err, query.ErrBusy):
		return CodeStoreUnavailable, "The event store could not be reached: run the search again"
	}
	return CodeInternal, "The search failed: report its id to the operator"
}

// write chạy một lần ghi với context không bị huỷ theo lúc tắt, có hạn riêng.
func (s *Service) write(ctx context.Context, run func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	defer cancel()
	return run(ctx)
}

// setScope ghi tập nguồn câu sẽ đọc, trước khi đọc.
func (r running) setScope(ctx context.Context, ids []string, readsAudit bool) error {
	s := r.s
	_, err := s.cfg.DB.Exec(ctx, "UPDATE siem.searches SET source_ids = $3, reads_audit = $4 WHERE search_id = $1 AND lease = $2",
		r.id, r.lease, ids, readsAudit)
	return err
}

// release trả câu về hàng chờ và trả lại lần chạy vừa tính: tắt có chủ ý, hay PostgreSQL chưa trả lời, không phải là
// một lần chạy hỏng. Câu đã có lời huỷ thì thành canceled chứ không chạy lại.
func (r running) release(ctx context.Context) {
	s := r.s
	err := s.write(ctx, func(ctx context.Context) error {
		_, err := s.cfg.DB.Exec(ctx, `UPDATE siem.searches SET state = CASE WHEN cancel_requested THEN 'canceled' ELSE 'queued' END,
    finished_at = CASE WHEN cancel_requested THEN now() END, attempts = attempts - 1, lease = NULL, lease_until = NULL
WHERE search_id = $1 AND lease = $2 AND state = 'running'`, r.id, r.lease)
		return err
	})
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "returning a search to the queue failed", logging.KeySearchID, r.id, logging.KeyError, err)
	}
}

// fail ghi câu là hỏng với mã code. Không bao giờ đi kèm kết quả.
func (r running) fail(ctx context.Context, code, detail string, read, total uint64) {
	s := r.s
	err := s.write(ctx, func(ctx context.Context) error {
		_, err := s.cfg.DB.Exec(ctx, `UPDATE siem.searches SET state = 'failed', error_code = $3, error_detail = $4, rows_read = $5,
    rows_total = $6, finished_at = now(), lease = NULL, lease_until = NULL
WHERE search_id = $1 AND lease = $2 AND state = 'running'`, r.id, r.lease, code, detail, int64(read), int64(total)) //nolint:gosec // G115: số dòng không tới 2^63
		return err
	})
	if err != nil {
		s.cfg.Log.WarnContext(ctx, "recording a failed search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		return
	}
	s.done(ctx, r, Failed, code, 0, read)
}

// cancelled ghi câu đã bị người dùng huỷ. Điều kiện cancel_requested làm nó không đụng tới một câu mà quyền chạy mất vì
// lý do khác.
func (r running) cancelled(ctx context.Context, read, total uint64) {
	s := r.s
	var changed bool
	err := s.write(ctx, func(ctx context.Context) error {
		tag, err := s.cfg.DB.Exec(ctx, `UPDATE siem.searches SET state = 'canceled', rows_read = $3, rows_total = $4, finished_at = now(),
    lease = NULL, lease_until = NULL
WHERE search_id = $1 AND lease = $2 AND state = 'running' AND cancel_requested`, r.id, r.lease, int64(read), int64(total)) //nolint:gosec // G115: số dòng không tới 2^63
		changed = tag.RowsAffected() > 0
		return err
	})
	switch {
	case err != nil:
		s.cfg.Log.WarnContext(ctx, "recording a canceled search failed", logging.KeySearchID, r.id, logging.KeyError, err)
	case !changed:
		s.cfg.Log.WarnContext(ctx, "search abandoned: the lease was lost", logging.KeySearchID, r.id)
	default:
		s.done(ctx, r, Canceled, "", 0, read)
	}
}

// finish lưu kết quả của câu trong một giao dịch: chỉ khi quyền chạy còn là của lần này và không có lời huỷ, nên một bản
// api đã mất quyền không ghi đè được kết quả của bản khác.
func (r running) finish(ctx context.Context, t query.Table, read, total uint64) {
	s := r.s
	pages, rows, size, flags, err := s.pages(t)
	if err == nil {
		err = s.write(ctx, func(ctx context.Context) error {
			return pgdb.Transact(ctx, s.cfg.DB, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `UPDATE siem.searches SET state = 'done', columns = $3, path = $4, partial = $5, result_rows = $6,
    result_bytes = $7, rows_read = $8, rows_total = $9, finished_at = now(), lease = NULL, lease_until = NULL
WHERE search_id = $1 AND lease = $2 AND state = 'running' AND NOT cancel_requested`,
					r.id, r.lease, t.Columns, t.Path, flags, rows, size, int64(read), int64(total)) //nolint:gosec // G115: số dòng không tới 2^63
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					return errLeaseLost
				}
				if _, err := tx.Exec(ctx, "DELETE FROM siem.search_results WHERE search_id = $1", r.id); err != nil {
					return err
				}
				for n, page := range pages {
					if _, err := tx.Exec(ctx, "INSERT INTO siem.search_results (search_id, page, rows) VALUES ($1, $2, $3)", r.id, n, page); err != nil {
						return err
					}
				}
				// Cùng giao dịch: tổng kết quả không bao giờ lộ ra ở mức quá trần.
				return s.expire(ctx, tx)
			})
		})
	}
	switch {
	case errors.Is(err, errLeaseLost):
		// Không dòng nào khớp: lời huỷ tới đúng lúc câu vừa xong, hay quyền đã mất.
		r.cancelled(ctx, read, total)
	case err != nil && errclass.Of(err) == errclass.Transient:
		// Chưa lưu được: trả câu về hàng chờ để chạy lại, thay vì báo hỏng một câu chạy đúng.
		s.cfg.Log.WarnContext(ctx, "saving search results failed", logging.KeySearchID, r.id, logging.KeyError, err)
		r.release(ctx)
	case err != nil:
		s.cfg.Log.ErrorContext(ctx, "saving search results failed", logging.KeySearchID, r.id, logging.KeyError, err)
		r.fail(ctx, CodeInternal, "The results could not be saved: report the search id to the operator", read, total)
	default:
		s.done(ctx, r, Done, "", rows, read)
	}
}

// done ghi số đo và một dòng log của một câu đã kết thúc. Không ghi câu: câu có thể chứa dữ liệu, và nguyên câu đã nằm
// ở kiểm toán.
func (s *Service) done(ctx context.Context, r running, state State, reason string, rows int, read uint64) {
	elapsed := time.Since(r.start)
	s.m.ended(r.kind, state, reason)
	s.m.seconds.Observe(elapsed.Seconds())
	s.m.rowsRead.Add(float64(read))
	s.cfg.Log.InfoContext(ctx, "search finished", logging.KeySearchID, r.id, logging.KeyState, string(state),
		logging.KeyReason, reason, logging.KeyCount, rows, logging.KeyDuration, elapsed)
}

// pages chia bảng thành các trang JSON [["ô",…],…], luôn có trang 0, và cắt ở trần dòng hay trần byte của kết quả. Byte
// không phải UTF-8 thành U+FFFD ở đây (encoding/json); trang một sự kiện đọc thẳng kho nên vẫn thấy byte thật.
func (s *Service) pages(t query.Table) (pages [][]byte, rows, size int, flags []string, err error) {
	flags = append([]string{}, t.Flags...)
	page := []byte{'['}
	inPage := 0
	// closePage kết trang đang dựng và thêm vào pages.
	closePage := func() {
		page = append(page, ']')
		pages, size = append(pages, page), size+len(page)
		page, inPage = []byte{'['}, 0
	}
	for _, row := range t.Rows {
		if rows == s.cfg.Limits.ResultRows {
			flags = append(flags, query.FlagStoredRows)
			break
		}
		b, err := json.Marshal(row)
		if err != nil {
			return nil, 0, 0, nil, fmt.Errorf("encode a result row: %w", err)
		}
		// Cộng dấu phẩy, hai dấu ngoặc của trang đang dựng.
		if size+len(page)+len(b)+2 > s.cfg.Limits.ResultBytes {
			flags = append(flags, query.FlagStoredBytes)
			break
		}
		if inPage > 0 {
			page = append(page, ',')
		}
		page = append(page, b...)
		rows, inPage = rows+1, inPage+1
		if inPage == s.cfg.Limits.PageRows {
			closePage()
		}
	}
	if inPage > 0 || len(pages) == 0 {
		closePage()
	}
	return pages, rows, size, flags, nil
}
