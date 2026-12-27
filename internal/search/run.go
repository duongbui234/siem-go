package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/query"
)

// claimLock là khoá advisory mà việc nhận và đặt câu xếp hàng ở đó, trên mọi tiến trình: "siem" "srch".
const claimLock int64 = 0x7369656d_73726368

const (
	// claimEvery là nhịp vòng nhận tự hỏi kho, cho câu đặt ở bản api khác.
	claimEvery = time.Second
	// leaseFor là hạn của quyền chạy một câu. Bằng trần thời gian mặc định của một câu.
	leaseFor = 30 * time.Second
	// writeTimeout là hạn ghi kết quả. Ghi dùng context không bị huỷ theo lúc tắt, để kết quả đã tính không bị bỏ.
	writeTimeout = 10 * time.Second
	// busyWait là khoảng chờ trước khi gửi lại khi kho đang chạy quá số câu.
	busyWait = 500 * time.Millisecond
)

// errLeaseLost là quyền chạy không còn của lần chạy này: kết quả của nó bị bỏ.
var errLeaseLost = errors.New("search: the lease is no longer ours")

// claimSQL nhận câu chờ lâu nhất của một người chưa chạy đủ số câu, và cấp quyền chạy. SKIP LOCKED để hai bản api
// không chờ nhau trên cùng một dòng.
const claimSQL = `UPDATE siem.searches SET state = 'running', lease = $1, lease_until = now() + $3::interval,
    attempts = attempts + 1, started_at = coalesce(started_at, now())
WHERE search_id = (
    SELECT q.search_id FROM siem.searches q
    WHERE q.state = 'queued'
      AND (SELECT count(*) FROM siem.searches r WHERE r.state = 'running' AND r.user_id = q.user_id) < $2
    ORDER BY q.created_at, q.search_id FOR UPDATE SKIP LOCKED LIMIT 1)
RETURNING search_id, user_id, key_id, query, earliest, latest`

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
	start            time.Time // lúc nhận, cho số đo thời gian chạy
}

// claim nhận một câu; ok = false khi không có câu nào nhận được.
func (s *Service) claim(ctx context.Context) (r running, ok bool, err error) {
	r = running{s: s, lease: uuid.New(), start: s.now()}
	err = pgdb.Transact(ctx, s.cfg.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", claimLock); err != nil {
			return err
		}
		return tx.QueryRow(ctx, claimSQL, r.lease, s.cfg.Limits.PerUser, leaseFor).Scan(&r.id, &r.user, &r.key, &r.query, &r.earliest, &r.latest)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return running{}, false, nil
	case err != nil:
		return running{}, false, fmt.Errorf("claim a search: %w", err)
	}
	return r, true, nil
}

// Run nhận và chạy câu tìm tới khi ctx bị huỷ, không quá Limits.Running câu cùng lúc. Tắt: các câu đang chạy bị huỷ và
// trả về hàng chờ, không tính là một lần chạy hỏng; Run chờ chúng xong rồi mới trả nil. Lỗi kho chỉ ghi log và thử lại
// ở nhịp sau: câu tìm không được làm cả api ngừng.
func (s *Service) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, s.cfg.Limits.Running)
	ticker := time.NewTicker(claimEvery)
	defer ticker.Stop()
	for {
		s.fill(ctx, &wg, slots)
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-ticker.C:
		}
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
		if err != nil && ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "claiming a search failed", logging.KeyError, err)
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
// không được thì quyền chạy tự hết hạn.
func (s *Service) execute(ctx context.Context, r running) {
	key := uuid.Nil
	if r.key != nil {
		key = *r.key
	}
	owner, err := s.cfg.Owners.Current(ctx, r.user, key)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "reading the owner of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		r.release(ctx)
		return
	}
	if !owner.Allows(auth.EventsSearch) {
		r.fail(ctx, CodeAccessLost, "The owner of this search may no longer search events", 0, 0)
		return
	}
	sources, ids, readsAudit := scopeOf(owner)
	if err := r.setScope(ctx, ids, readsAudit); err != nil {
		if ctx.Err() == nil {
			s.cfg.Log.WarnContext(ctx, "recording the scope of a search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		r.release(ctx)
		return
	}
	plan, err := query.Compile(r.query)
	if err != nil {
		// Đã biên dịch được lúc đặt; chỉ xảy ra khi bản api này cũ hơn bản đã nhận câu.
		r.fail(ctx, CodeInternal, "This version of siem-go cannot read the query", 0, 0)
		return
	}

	var read, total atomic.Uint64
	qctx, cancel := context.WithTimeout(ctx, s.cfg.Limits.Timeout)
	defer cancel()
	if s.cfg.Progress != nil {
		qctx = s.cfg.Progress(qctx, func(rows, all uint64) { read.Add(rows); total.Add(all) })
	}
	table, err := s.query(qctx, plan, query.TimeRange{From: r.earliest, To: r.latest}, sources)
	switch {
	case err == nil:
		r.finish(ctx, table, read.Load(), total.Load())
	case ctx.Err() != nil:
		r.release(ctx)
	default:
		code, detail := classify(qctx, err)
		if code == CodeInternal {
			s.cfg.Log.ErrorContext(ctx, "search failed", logging.KeySearchID, r.id, logging.KeyError, err)
		}
		r.fail(ctx, code, detail, read.Load(), total.Load())
	}
}

// query chạy câu, gửi lại khi kho đang quá số câu, trong hạn của ctx.
func (s *Service) query(ctx context.Context, plan *query.Plan, r query.TimeRange, sources query.Sources) (query.Table, error) {
	for {
		t, err := query.Run(ctx, s.cfg.Store, plan, r, sources, s.cfg.Limits.Query)
		if !errors.Is(err, query.ErrBusy) {
			return t, err
		}
		timer := time.NewTimer(busyWait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return query.Table{}, err
		case <-timer.C:
		}
	}
}

// scopeOf đổi quyền của người đặt thành tập nguồn được đọc, và thành thứ ghi lại trên câu: ids nil là mọi nguồn.
// Nguồn "audit" chỉ đọc được khi có audit.read.
func scopeOf(p auth.Principal) (sources query.Sources, ids []string, readsAudit bool) {
	readsAudit = p.Allows(auth.AuditRead)
	if p.Scope.All() {
		if readsAudit {
			return query.AllSources(), nil, true
		}
		return query.AllSources(auditSource), nil, false
	}
	ids = p.Scope.Sources()
	if !readsAudit {
		ids = slices.DeleteFunc(ids, func(id string) bool { return id == auditSource })
	}
	return query.OnlySources(ids), ids, readsAudit && slices.Contains(ids, auditSource)
}

// auditSource là mã nguồn của bản sao nhật ký kiểm toán trong kho sự kiện.
const auditSource = "audit"

// classify đổi lỗi của một lần chạy thành mã lỗi và câu nói với người đặt. Câu nói không mang dữ liệu nào của kho.
func classify(ctx context.Context, err error) (code, detail string) {
	if le, ok := errors.AsType[*query.LimitError](err); ok {
		switch le.Limit {
		case query.LimitRows:
			return CodeLimitRows, "Too many events to aggregate: narrow the time range or add filters"
		case query.LimitMemory:
			return CodeLimitMemory, "The search needs more memory than allowed: narrow the time range or add filters"
		}
		return CodeLimitTime, "The search took longer than allowed: narrow the time range or add filters"
	}
	switch {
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
// một lần chạy hỏng.
func (r running) release(ctx context.Context) {
	s := r.s
	err := s.write(ctx, func(ctx context.Context) error {
		_, err := s.cfg.DB.Exec(ctx, `UPDATE siem.searches SET state = 'queued', attempts = attempts - 1, lease = NULL, lease_until = NULL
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

// finish lưu kết quả của câu trong một giao dịch: chỉ khi quyền chạy còn là của lần này, nên một bản api đã mất quyền
// không ghi đè được kết quả của bản khác.
func (r running) finish(ctx context.Context, t query.Table, read, total uint64) {
	s := r.s
	pages, rows, size, flags, err := s.pages(t)
	if err == nil {
		err = s.write(ctx, func(ctx context.Context) error {
			return pgdb.Transact(ctx, s.cfg.DB, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `UPDATE siem.searches SET state = 'done', columns = $3, path = $4, partial = $5, result_rows = $6,
    result_bytes = $7, rows_read = $8, rows_total = $9, finished_at = now(), lease = NULL, lease_until = NULL
WHERE search_id = $1 AND lease = $2 AND state = 'running'`,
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
				return nil
			})
		})
	}
	switch {
	case errors.Is(err, errLeaseLost):
		s.cfg.Log.WarnContext(ctx, "search results dropped: the lease was lost", logging.KeySearchID, r.id)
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
	elapsed := s.now().Sub(r.start)
	s.m.total.WithLabelValues(string(state), reason).Inc()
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
