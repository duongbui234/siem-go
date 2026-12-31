// Package search giữ vòng đời của một câu tìm chạy nền (LLD 08 mục 3.2): tạo, nhận, chạy, lưu kết quả, đọc lại. Đây
// là nơi duy nhất viết SQL lên siem.searches và siem.search_results. Nó không biết HTTP: api và web gọi nó.
//
// Một câu đi từ "queued" tới "running" tới "done" hay "failed". Câu chạy với quyền của người đặt tại LÚC CHẠY, không
// phải lúc đặt, và người đọc kết quả phải còn thấy được mọi nguồn mà câu đã đọc (INV-09). Kết quả không bao giờ là
// bảng rỗng khi thật ra là không đọc được (INV-06).
package search

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/query"
)

// State là trạng thái của một câu tìm, đúng các giá trị mà cột state nhận.
type State string

// Các trạng thái (LLD 08 mục 3.2).
const (
	Queued   State = "queued"
	Running  State = "running"
	Done     State = "done"
	Failed   State = "failed"
	Canceled State = "canceled"
	Expired  State = "expired"
)

// Mã lỗi của một câu failed. Chúng là một phần của REST: thêm được, đổi nghĩa thì không.
const (
	CodeLimitRows        = "limit-rows"
	CodeLimitTime        = "limit-time"
	CodeLimitMemory      = "limit-memory"
	CodeLimitGroups      = "limit-groups"  // kết quả cắt ở trần nhóm hay values đi tiếp vào xếp hạng, gom, pivot
	CodeLimitBuckets     = "limit-buckets" // timechart quá 10.000 ô thời gian
	CodeStoreUnavailable = "store-unavailable"
	CodeAccessLost       = "access-lost"
	CodeRunnerLost       = "runner-lost" // hai lần chạy đều mất quyền giữa chừng
	CodeInternal         = "internal"
)

// Tên trong kiểm toán của việc đặt và việc huỷ một câu tìm.
const (
	Action       = "events.search"
	CancelAction = "search.cancel"
)

var (
	// ErrNotFound là câu tìm không có, của người khác, hay người xem không còn thấy được những nguồn nó đã đọc. Ba
	// trường hợp trả như nhau, để không ai dò được câu của người khác.
	ErrNotFound = errors.New("no such search")
	// ErrQueueFull là đủ số câu chờ, của cả bản cài hay của người này: thử lại sau.
	ErrQueueFull = errors.New("too many searches are waiting")
	// ErrExpired là kết quả đã quá hạn giữ và đã bị xoá.
	ErrExpired = errors.New("the results have expired")
	// ErrResultLost là câu đã xong nhưng kết quả không còn (PostgreSQL sập làm rỗng bảng kết quả): phải chạy lại.
	ErrResultLost = errors.New("the results are gone; run the search again")
	// ErrBadRange là khoảng thời gian rỗng hay ngược.
	ErrBadRange = errors.New("earliest must be before latest")
	// ErrLookupAccess là câu đọc bảng tra của người không có quyền xem luật (T-82).
	ErrLookupAccess = errors.New(`"lookup" and "inputlookup" need the permission to read rules`)
)

// NotDoneError là đọc kết quả của một câu chưa có kết quả.
type NotDoneError struct{ State State }

// Error nói câu đang ở trạng thái nào.
func (e *NotDoneError) Error() string { return "the search is " + string(e.State) + ", not done" }

// TimeError là một mốc thời gian viết sai.
type TimeError struct{ Param string } // "earliest" hay "latest"

// Error nói mốc nào sai và hai dạng được nhận.
func (e *TimeError) Error() string {
	return e.Param + ` must be RFC 3339, "now", or a time ago like -15m, -2h or -7d`
}

// Limits là trần của một bản api (LLD 08 mục 5).
type Limits struct {
	Running     int           // câu chạy cùng lúc của tiến trình này
	PerUser     int           // câu chạy cùng lúc của một người, trên cả bản cài
	Waiting     int           // câu đang chờ, cả bản cài
	UserWaiting int           // câu đang chờ của một người
	Timeout     time.Duration // thời gian chạy tối đa của một câu
	// BacktestTimeout là trần của một lần thử luật, dài hơn trần riêng của bộ thử (5 phút) để bộ thử kịp trả phần đã xong.
	BacktestTimeout time.Duration
	ResultRows      int          // số dòng kết quả giữ lại
	ResultBytes     int          // số byte kết quả giữ lại, đã mã hoá
	PageRows        int          // số dòng một trang
	Query           query.Limits // trần của bộ tính

	Lease      time.Duration // hạn của quyền chạy; không gia hạn được quá hạn này thì lần chạy tự bỏ
	Renew      time.Duration // nhịp gia hạn, cũng là độ trễ tối đa để thấy một lời huỷ
	SweepEvery time.Duration // nhịp dọn
	Retain     time.Duration // giữ kết quả bao lâu sau khi câu xong
	TotalBytes int64         // tổng byte kết quả của cả bản cài
	RowsRetain time.Duration // giữ dòng câu tìm bao lâu
	Saved      int           // số câu đã lưu của một người
}

// DefaultLimits là trần của một kiểu cài. Kiểu một máy chạy ít câu cùng lúc hơn, vì ClickHouse chung máy với mọi thứ
// khác và đường ghi phải còn chỗ (NFR-17).
func DefaultLimits(p install.Profile) Limits {
	l := Limits{
		Running: 4, PerUser: 3, Waiting: 20, UserWaiting: 10, Timeout: 30 * time.Second, BacktestTimeout: 6 * time.Minute,
		ResultRows: 10_000, ResultBytes: 16 << 20, PageRows: 500,
		Query: query.Limits{ScanRows: 1_000_000, Groups: 100_000, ListRows: 10_000, ListBytes: 16 << 20},
		Lease: 30 * time.Second, Renew: time.Second, SweepEvery: time.Minute,
		Retain: 24 * time.Hour, TotalBytes: 2 << 30, RowsRetain: 7 * 24 * time.Hour, Saved: 100,
	}
	if p == install.Single {
		l.Running, l.PerUser = 2, 2
	}
	return l
}

// Owners trả quyền lúc này của người đặt câu, qua khoá nếu câu đặt bằng khoá. *auth.Authenticator cài nó.
type Owners interface {
	Current(ctx context.Context, userID, keyID uuid.UUID) (auth.Principal, error)
}

// Config là thứ Service cần. Mọi trường bắt buộc trừ Progress.
type Config struct {
	DB     *pgxpool.Pool // role siem_api
	Store  query.Store   // kho sự kiện, tài khoản siem_search
	Lookup Lookup        // đọc một sự kiện cho trang xem sự kiện, cùng tài khoản
	Owners Owners
	// Progress gắn vào context của một lần chạy một hàm nhận phần tăng thêm của số dòng đã đọc và sẽ đọc; nil thì
	// không đếm.
	Progress func(ctx context.Context, fn func(rows, total uint64)) context.Context
	// Backtest chạy một lần thử luật; nil thì tiến trình này không nhận lần thử nào.
	Backtest BacktestFunc
	// Tables đọc các bảng tra mang tên names cho câu dùng "lookup" hay "inputlookup" (LLD 12 mục 3.10.4). nil thì tiến
	// trình này từ chối câu như vậy.
	Tables func(ctx context.Context, names []string) (query.Tables, error)
	// Denials ghi lần từ chối câu đọc bảng tra vào kiểm toán; nil thì không ghi. Ghi ở đây để trang web và REST như nhau.
	Denials Denials
	Limits  Limits
	Log     *slog.Logger
	Metrics prometheus.Registerer
}

// Denials ghi một việc bị từ chối, gộp các dòng giống nhau (audit.Folder).
type Denials interface {
	Denied(ctx context.Context, typed string, e audit.Entry)
}

// Service là phần câu tìm của một bản api. An toàn khi dùng đồng thời; Run chạy đúng một lần.
type Service struct {
	cfg  Config
	wake chan struct{} // đệm 1: có câu mới ở bản này, hay một chỗ chạy vừa trống
	now  func() time.Time
	m    metrics
	// outage theo dõi PostgreSQL theo lời của vòng nhận.
	outage *errclass.OutageTracker
}

// New kiểm cấu hình và đăng ký metric. Chưa hỏi kho nào.
func New(cfg Config) (*Service, error) {
	l := cfg.Limits
	switch {
	case cfg.DB == nil || cfg.Store.Scanner == nil || cfg.Lookup == nil || cfg.Owners == nil || cfg.Log == nil || cfg.Metrics == nil:
		return nil, errors.New("search: DB, Store, Lookup, Owners, Log and Metrics are required")
	case l.Running < 1 || l.PerUser < 1 || l.Waiting < 1 || l.UserWaiting < 1 || l.Timeout <= 0 || l.BacktestTimeout <= 0 ||
		l.ResultRows < 1 || l.ResultBytes < 2 || l.PageRows < 1 || l.Renew <= 0 || l.Lease <= l.Renew || l.SweepEvery <= 0 ||
		l.Retain <= 0 || l.TotalBytes < 1 || l.RowsRetain <= 0 || l.Saved < 1:
		return nil, errors.New("search: limits are not set; start from DefaultLimits")
	}
	s := &Service{cfg: cfg, wake: make(chan struct{}, 1), now: time.Now, outage: errclass.NewOutageTracker(outageAfter)}
	if err := s.m.register(cfg.Metrics); err != nil {
		return nil, err
	}
	return s, nil
}

// poke đánh thức vòng nhận mà không bao giờ chờ.
func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Check chạy thử một câu đọc trên hai bảng, để thiếu bảng hay thiếu quyền lộ ra lúc khởi động.
func (s *Service) Check(ctx context.Context) error {
	_, err := s.cfg.DB.Exec(ctx, "SELECT s.kind, s.params FROM siem.searches s JOIN siem.search_results r USING (search_id) LIMIT 0")
	if err != nil {
		return fmt.Errorf("read the search tables: %w", err)
	}
	return nil
}

// Search là một câu tìm như người đặt nó thấy.
type Search struct {
	ID    uuid.UUID
	State State
	Kind  string // KindQuery hay KindBacktest
	// Lookups là các bảng tra câu đã đọc, kèm số bản; rỗng khi câu không đọc bảng hay chưa chạy.
	Lookups              []query.TableUse
	Query                string // lần thử luật: câu của luật đang thử
	Rule                 string // lần thử luật: mã luật; rỗng ở câu thường
	Earliest, Latest     time.Time
	CreatedAt            time.Time
	FinishedAt           time.Time // zero khi chưa xong
	RowsRead, RowsTotal  int64     // dòng kho đã đọc và sẽ đọc
	Path                 string    // query.PathClickHouse hay query.PathGo; rỗng khi chưa xong
	Partial              []string  // các cờ query.Flag…; rỗng là đủ
	ErrorCode, ErrorText string    // chỉ khi failed
	Canceling            bool      // đã có lời huỷ mà câu chưa dừng hẳn
	Warnings             []string  // câu chạy được nhưng người viết nên biết (query.Plan.Warnings)

	// Phần để kiểm quyền và chia trang, không ra ngoài gói.
	sources    []string // nguồn được đọc lúc chạy; nil là mọi nguồn
	readsAudit bool
	columns    []string
	rows       int // số dòng kết quả đã lưu
}

// Request là một câu tìm người gọi muốn chạy. Earliest rỗng là "-24h", Latest rỗng là "now".
type Request struct{ Query, Earliest, Latest string }

// Origin là nơi yêu cầu đến, cho kiểm toán.
type Origin struct {
	ClientIP  netip.Addr
	RequestID string
}

// parseTime đọc một mốc của yêu cầu: rỗng thì def, còn lại đúng những dạng earliest= trong câu nhận.
func parseTime(s, def string, now time.Time) (time.Time, bool) {
	if s == "" {
		s = def
	}
	b, err := query.ParseBound(s)
	if err != nil {
		return time.Time{}, false
	}
	return b.Resolve(now), true
}

// checkQuery là phép kiểm một câu trước khi cất nó, dùng khi đặt và khi lưu: q phải là chữ mà PostgreSQL cất được
// (UTF-8 đúng, không byte NUL), rồi phải biên dịch được. Ngôn ngữ truy vấn thì nhận mọi byte trong chuỗi, nên thiếu
// vế đầu là câu đó đi tới tận PostgreSQL và người gọi nhận "lỗi trong máy chủ". Lỗi luôn là *query.SyntaxError.
func checkQuery(q string) (*query.Plan, error) {
	for i := 0; i < len(q); {
		r, n := utf8.DecodeRuneInString(q[i:])
		if r == 0 || r == utf8.RuneError && n == 1 { // n == 1 phân biệt byte hỏng với chữ U+FFFD viết thật
			return nil, &query.SyntaxError{Pos: i, Msg: "the query holds a byte that is not text", Hint: "remove the NUL or broken byte"}
		}
		i += n
	}
	return query.Compile(q)
}

// checkLookups kiểm câu plan đọc bảng tra trước khi cất nó: by phải có quyền xem luật (T-82), và mọi bảng, mọi cột câu
// nêu phải có. Lỗi là ErrLookupAccess (đã ghi kiểm toán), *query.SyntaxError, hay lỗi đọc bảng. Câu không đọc bảng thì
// qua luôn.
func (s *Service) checkLookups(ctx context.Context, by auth.Principal, plan *query.Plan, from Origin) error {
	names := plan.TableNames()
	if len(names) == 0 {
		return nil
	}
	if !by.Allows(auth.RulesRead) {
		if s.cfg.Denials != nil {
			s.cfg.Denials.Denied(ctx, by.Actor, audit.Entry{Actor: by.Actor, Action: Action, ClientIP: from.ClientIP, RequestID: from.RequestID})
		}
		return ErrLookupAccess
	}
	if s.cfg.Tables == nil {
		return errors.New("search: this process reads no lookup tables")
	}
	tables, err := s.cfg.Tables(ctx, names)
	if err != nil {
		return fmt.Errorf("read lookup tables: %w", err)
	}
	_, err = plan.Bind(tables)
	return err
}

// checkSeen từ chối câu dùng "lookup first_seen_…" của người không được đọc mọi nguồn (T-89): bảng first_seen gom từ mọi
// nguồn, nên câu trả lời "đã thấy" nói được điều đã xảy ra ở nguồn người đó không được đọc. Kiểm ngay lúc đặt để người gọi
// nhận 403 kèm lý do; query.Run vẫn kiểm lại lúc chạy, vì phạm vi có thể hẹp đi giữa hai lúc. Lỗi là
// query.ErrNeedAllSources, đã ghi kiểm toán.
func (s *Service) checkSeen(ctx context.Context, by auth.Principal, plan *query.Plan, from Origin) error {
	if !plan.ReadsSeen() || SourcesOf(by).CoversEverySource() {
		return nil
	}
	if s.cfg.Denials != nil {
		s.cfg.Denials.Denied(ctx, by.Actor, audit.Entry{Actor: by.Actor, Action: Action, ClientIP: from.ClientIP, RequestID: from.RequestID})
	}
	return query.ErrNeedAllSources
}

// insertSearch thêm một câu ở trạng thái chờ.
const insertSearch = `INSERT INTO siem.searches (search_id, user_id, key_id, query, earliest, latest, kind, params)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING created_at`

// countWaiting đếm câu đang chờ của cả bản cài và của một người.
const countWaiting = `SELECT count(*), count(*) FILTER (WHERE user_id = $1) FROM siem.searches WHERE state = 'queued'`

// Create đặt một câu tìm cho by. Câu được biên dịch ngay, nên câu sai bị từ chối trước khi ghi gì (lỗi là
// *query.SyntaxError). "now" và mốc tương đối được tính MỘT lần ở đây: mọi trang của kết quả nói về cùng một khoảng.
//
// Lỗi khác là *TimeError, ErrBadRange, ErrQueueFull, ErrLookupAccess, query.ErrNeedAllSources, hay lỗi của PostgreSQL.
func (s *Service) Create(ctx context.Context, by auth.Principal, req Request, from Origin) (Search, error) {
	plan, err := checkQuery(req.Query)
	if err != nil {
		return Search{}, err
	}
	if err := s.checkLookups(ctx, by, plan, from); err != nil {
		return Search{}, err
	}
	if err := s.checkSeen(ctx, by, plan, from); err != nil {
		return Search{}, err
	}
	now := s.now().Truncate(time.Millisecond)
	out := Search{ID: uuid.Must(uuid.NewV7()), State: Queued, Kind: KindQuery, Query: req.Query}
	var ok bool
	if out.Earliest, ok = parseTime(req.Earliest, "-24h", now); !ok {
		return Search{}, &TimeError{Param: "earliest"}
	}
	if out.Latest, ok = parseTime(req.Latest, "now", now); !ok {
		return Search{}, &TimeError{Param: "latest"}
	}
	// Mốc viết trong câu đè lên mốc của yêu cầu, tính từ cùng "now".
	r := plan.Range(query.TimeRange{From: out.Earliest, To: out.Latest}, now)
	out.Earliest, out.Latest = r.From, r.To
	if !out.Earliest.Before(out.Latest) {
		return Search{}, ErrBadRange
	}
	if err := s.enqueue(ctx, by, &out, nil, from, map[string]string{}); err != nil {
		return Search{}, err
	}
	return out, nil
}

// enqueue đưa câu out vào hàng chờ bằng một giao dịch làm cả ba việc: kiểm trần hàng chờ (ErrQueueFull), thêm câu, ghi
// kiểm toán. Không kiểm toán được thì không có câu tìm. detail nhận thêm câu và khoảng thời gian. params nil là câu
// thường. Điền out.CreatedAt.
func (s *Service) enqueue(ctx context.Context, by auth.Principal, out *Search, params []byte, from Origin, detail map[string]string) error {
	var key *uuid.UUID
	if by.KeyID != uuid.Nil {
		key = &by.KeyID
	}
	detail["query"] = out.Query
	detail["earliest"] = out.Earliest.UTC().Format(time.RFC3339Nano)
	detail["latest"] = out.Latest.UTC().Format(time.RFC3339Nano)
	err := audit.Do(ctx, s.cfg.DB, func(tx pgx.Tx) (audit.Entry, error) {
		var all, mine int
		// Cùng khoá với vòng nhận, nên đếm câu chờ là đúng dù nhiều bản api đặt câu cùng lúc.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", claimLock); err != nil {
			return audit.Entry{}, fmt.Errorf("lock the search queue: %w", err)
		}
		if err := tx.QueryRow(ctx, countWaiting, by.UserID).Scan(&all, &mine); err != nil {
			return audit.Entry{}, fmt.Errorf("count waiting searches: %w", err)
		}
		if all >= s.cfg.Limits.Waiting || mine >= s.cfg.Limits.UserWaiting {
			return audit.Entry{}, ErrQueueFull
		}
		if err := tx.QueryRow(ctx, insertSearch, out.ID, by.UserID, key, out.Query, out.Earliest, out.Latest, out.Kind, params).Scan(&out.CreatedAt); err != nil {
			return audit.Entry{}, fmt.Errorf("add the search: %w", err)
		}
		return audit.Entry{
			Actor: by.Actor, Action: Action, Object: out.ID.String(), Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: detail,
		}, nil
	})
	if err != nil {
		return err
	}
	s.poke()
	return nil
}

// selectSearch đọc một câu của đúng người hỏi.
const selectSearch = `SELECT state, query, earliest, latest, created_at, finished_at, rows_read, rows_total, path, partial,
    error_code, error_detail, source_ids, reads_audit, columns, coalesce(result_rows, 0),
    cancel_requested AND state IN ('queued', 'running'), kind, params
FROM siem.searches WHERE search_id = $1 AND user_id = $2`

// Get trả câu id của by. Chỉ chủ đọc được câu của mình. Câu đã xong mà by không còn thấy được những nguồn nó đã đọc,
// hay mất audit.read trong khi nó đọc nguồn kiểm toán, thì trả ErrNotFound như câu không có.
func (s *Service) Get(ctx context.Context, by auth.Principal, id uuid.UUID) (Search, error) {
	out := Search{ID: id}
	var finished *time.Time
	var raw []byte
	err := s.cfg.DB.QueryRow(ctx, selectSearch, id, by.UserID).Scan(&out.State, &out.Query, &out.Earliest, &out.Latest, &out.CreatedAt,
		&finished, &out.RowsRead, &out.RowsTotal, &out.Path, &out.Partial, &out.ErrorCode, &out.ErrorText, &out.sources, &out.readsAudit,
		&out.columns, &out.rows, &out.Canceling, &out.Kind, &raw)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Search{}, ErrNotFound
	case err != nil:
		return Search{}, fmt.Errorf("read the search: %w", err)
	}
	if finished != nil {
		out.FinishedAt = *finished
	}
	if out.State == Done && !visible(by, out.sources, out.readsAudit) {
		return Search{}, ErrNotFound
	}
	// Câu nhắc tính lại từ câu đã cất thay vì cất thêm một cột; câu dài tối đa 8 KiB. Bản api cũ không đọc được câu
	// (lỗi biên dịch) thì không có câu nhắc, còn kết cục của câu đã do attempt ghi. Lần thử luật, và câu đọc bảng tra, cất
	// câu nhắc trong params.
	var p params
	if json.Unmarshal(raw, &p) != nil {
		p = params{}
	}
	if !readsTablesAllowed(by, p) {
		return Search{}, ErrNotFound
	}
	switch {
	case out.Kind == KindBacktest:
		out.Rule, out.Warnings = p.Rule, p.Warnings
	case len(p.Lookups) > 0:
		out.Lookups, out.Warnings = p.Lookups, p.Warnings
	default:
		if plan, err := query.Compile(out.Query); err == nil {
			out.Warnings = plan.Warnings
		}
	}
	return out, nil
}

// readsTablesAllowed báo by còn được xem một câu có params p: kết quả của câu đã đọc bảng tra mang ô của bảng, nên người
// đã mất quyền xem luật không đọc lại được (T-82). Câu không đọc bảng thì luôn đúng.
func readsTablesAllowed(by auth.Principal, p params) bool {
	return len(p.Lookups) == 0 || by.Allows(auth.RulesRead)
}

// visible cho biết by có được xem kết quả đọc từ sources (nil là mọi nguồn) không. Một câu không đọc nguồn nào (tập
// rỗng) thì không có dữ liệu nào để lộ.
func visible(by auth.Principal, sources []string, readsAudit bool) bool {
	switch {
	case readsAudit && !by.Allows(auth.AuditRead):
		return false
	case sources == nil:
		return by.Scope.All()
	case len(sources) == 0:
		return true
	}
	return by.Scope.Covers(sources)
}

// recentSearches đọc các câu mới nhất của một người; chỉ mục searches_user_idx phục vụ đúng thứ tự này.
const recentSearches = `SELECT search_id, state, query, earliest, latest, created_at, source_ids, reads_audit, params
FROM siem.searches WHERE user_id = $1 AND kind = 'query' ORDER BY created_at DESC LIMIT $2`

// Recent trả tối đa n câu tìm mới nhất của by, mới trước, cho trang tìm kiếm; lần thử luật không nằm ở đây. Mỗi câu chỉ có ID, State, Query, Earliest,
// Latest và CreatedAt. Câu đã xong mà by không còn thấy được những nguồn nó đã đọc bị bỏ ra, như Get trả ErrNotFound
// cho nó (INV-09), nên danh sách có thể ngắn hơn n dù còn câu cũ hơn. Lỗi là của PostgreSQL.
func (s *Service) Recent(ctx context.Context, by auth.Principal, n int) ([]Search, error) {
	rows, err := s.cfg.DB.Query(ctx, recentSearches, by.UserID, n)
	if err != nil {
		return nil, fmt.Errorf("list recent searches: %w", err)
	}
	defer rows.Close()
	var out []Search
	for rows.Next() {
		var x Search
		var raw []byte
		if err := rows.Scan(&x.ID, &x.State, &x.Query, &x.Earliest, &x.Latest, &x.CreatedAt, &x.sources, &x.readsAudit, &raw); err != nil {
			return nil, fmt.Errorf("list recent searches: %w", err)
		}
		var p params
		if json.Unmarshal(raw, &p) != nil {
			p = params{}
		}
		if x.State != Done || visible(by, x.sources, x.readsAudit) && readsTablesAllowed(by, p) {
			out = append(out, x)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list recent searches: %w", err)
	}
	return out, nil
}

// Page là một trang kết quả.
type Page struct {
	Columns []string
	Rows    [][]string
	Next    int // số trang kế; 0 khi hết
	Partial []string
	Path    string
}

// Page trả trang page (từ 0) của câu id. Lỗi: như Get; *NotDoneError khi chưa xong hay đã hỏng; ErrExpired;
// ErrResultLost khi câu đã xong mà trang không còn, kể cả trang 0 của một kết quả 0 dòng.
func (s *Service) Page(ctx context.Context, by auth.Principal, id uuid.UUID, page int) (Page, error) {
	search, err := s.Get(ctx, by, id)
	switch {
	case err != nil:
		return Page{}, err
	case search.State == Expired:
		return Page{}, ErrExpired
	case search.State != Done:
		return Page{}, &NotDoneError{State: search.State}
	}
	pages := max(1, (search.rows+s.cfg.Limits.PageRows-1)/s.cfg.Limits.PageRows)
	if page < 0 || page >= pages {
		return Page{}, ErrNotFound
	}
	var raw []byte
	err = s.cfg.DB.QueryRow(ctx, "SELECT rows FROM siem.search_results WHERE search_id = $1 AND page = $2", id, page).Scan(&raw)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Page{}, ErrResultLost
	case err != nil:
		return Page{}, fmt.Errorf("read a result page: %w", err)
	}
	out := Page{Columns: search.columns, Partial: search.Partial, Path: search.Path}
	if err := json.Unmarshal(raw, &out.Rows); err != nil {
		return Page{}, fmt.Errorf("decode a result page: %w", err)
	}
	if page+1 < pages {
		out.Next = page + 1
	}
	return out, nil
}

// lockSearch đọc và khoá dòng của một câu trước khi huỷ, để lời huỷ không chen giữa lúc câu đang được nhận hay đang ghi
// kết quả.
const lockSearch = `SELECT user_id, state, cancel_requested, kind FROM siem.searches WHERE search_id = $1 FOR UPDATE`

// markCanceled huỷ ngay câu đang chờ; câu đang chạy thì chỉ để lại lời huỷ, tiến trình giữ quyền thấy ở lần gia hạn kế.
const markCanceled = `UPDATE siem.searches SET cancel_requested = true,
    state = CASE WHEN state = 'queued' THEN 'canceled' ELSE state END,
    finished_at = CASE WHEN state = 'queued' THEN now() END
WHERE search_id = $1`

// Cancel huỷ câu id. Chủ huỷ được câu của mình; người có searches.cancel_any huỷ được câu của bất kỳ ai, nhưng quyền đó
// không cho đọc câu (Nano17). Không có câu, hay câu của người khác mà by không có quyền đó: ErrNotFound, như nhau. Câu
// đã kết thúc hay đã được huỷ rồi: không làm gì, không thêm dòng kiểm toán, trả nil.
//
// Trả nil với một câu đang chạy nghĩa là lời huỷ đã bền, chưa nghĩa là kho đã dừng: bản api đang chạy thấy nó trong
// Limits.Renew rồi mới huỷ truy vấn.
func (s *Service) Cancel(ctx context.Context, by auth.Principal, id uuid.UUID, from Origin) error {
	wasQueued := false
	var kind string
	err := audit.Do(ctx, s.cfg.DB, func(tx pgx.Tx) (audit.Entry, error) {
		var owner uuid.UUID
		var state State
		var asked bool
		err := tx.QueryRow(ctx, lockSearch, id).Scan(&owner, &state, &asked, &kind)
		switch {
		case errors.Is(err, pgx.ErrNoRows), err == nil && owner != by.UserID && !by.Allows(auth.SearchesCancelAny):
			return audit.Entry{}, ErrNotFound
		case err != nil:
			return audit.Entry{}, fmt.Errorf("read the search: %w", err)
		case asked || state != Queued && state != Running:
			return audit.Entry{}, audit.ErrNoChange
		}
		if _, err := tx.Exec(ctx, markCanceled, id); err != nil {
			return audit.Entry{}, fmt.Errorf("cancel the search: %w", err)
		}
		wasQueued = state == Queued
		return audit.Entry{
			Actor: by.Actor, Action: CancelAction, Object: id.String(), Result: audit.OK,
			ClientIP: from.ClientIP, RequestID: from.RequestID,
		}, nil
	})
	if err == nil && wasQueued {
		s.m.ended(kind, Canceled, "") // câu đang chạy thì bản chạy nó đếm
	}
	return err
}
