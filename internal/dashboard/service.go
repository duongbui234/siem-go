package dashboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/localtime"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/search"
)

// Trần và nhịp của việc chạy ô (LLD 11b mục 2.5, 2.8).
const (
	// freshFor là tuổi của một kết quả còn được trả thẳng. Ngắn hơn nhịp tự làm mới nhỏ nhất (60 s), để mỗi lượt làm mới
	// có số mới.
	freshFor = 30 * time.Second
	// keepFor là tuổi của số cũ còn được hiện khi kho không trả lời.
	keepFor = time.Hour
	// pageWait là lâu nhất một trang chờ số; quá thì ô hiện số cũ hay "đang tính", việc tính vẫn chạy tiếp.
	pageWait = 10 * time.Second
	// computeTimeout là hạn của một lần tính, gồm cả chờ làn. Câu trên kho còn có hạn riêng của Reader.
	computeTimeout = time.Minute
	maxPending     = 100      // lần tính đang chờ làn và đang chạy
	maxEntries     = 256      // kết quả được cất
	maxBytes       = 32 << 20 // tổng cỡ bảng được cất, ước lượng
	maxRows        = 1000     // dòng giữ cho một ô
	maxValue       = 1 << 10  // byte của một giá trị biến
	maxAuditDetail = 60 << 10 // chi tiết kiểm toán lớn hơn thì câu thay bằng băm; trần của audit là 64 KiB
	defaultFrom    = "-24h"
	defaultTo      = "now"
)

// ViewAction là tên trong kiểm toán của một lượt xem trang.
const ViewAction = "dashboard.view"

// Mã lỗi riêng của ô, cạnh các mã của search.
const (
	CodeBusy        = "busy"         // quá nhiều ô đang chờ tính
	CodeBadVariable = "bad-variable" // giá trị biến không hợp với trường mà ô này so
	CodeBadPanel    = "bad-panel"    // ô của một trang đã lưu mà bản này không còn biên dịch được
	// CodeNeedsAllSources: ô đọc lịch sử lần đầu thấy, gom từ mọi nguồn, mà người xem chỉ được đọc vài nguồn (T-89).
	CodeNeedsAllSources = "needs-all-sources"
)

// maxSeenRows là số địa chỉ nhiều nhất mà ô "seen" của một người hiện (LLD 14 mục 3.5).
const maxSeenRows = 50

var (
	// ErrNoPage là không có trang đó.
	ErrNoPage = errors.New("no such dashboard")
	// ErrForbidden là người xem không được tìm sự kiện.
	ErrForbidden = errors.New("the viewer may not search events")
)

// InputError là một tham số của người xem không dùng được. Param là "earliest", "latest" hay "var.<tên>"; Msg nói vì
// sao, tiếng Anh, và không chép lại giá trị.
type InputError struct{ Param, Msg string }

// Error ghép tên tham số với lý do.
func (e *InputError) Error() string { return e.Param + ": " + e.Msg }

// Reader đọc kho thay cho một người, theo quyền của họ; search.Reader cài nó. Interface để test đếm được số câu tới
// kho và làm kho chậm.
type Reader interface {
	Read(ctx context.Context, by auth.Principal, plan *query.Plan, r query.TimeRange) (query.Table, error)
}

// SeenReader tra lịch sử lần đầu thấy (ADR-0061) cho ô "seen" của trang hồ sơ; storage.Events cài nó. Không đi qua Reader
// vì đây là tra khoá trên bảng first_seen, không đọc sự kiện.
type SeenReader interface {
	SeenHistory(ctx context.Context, kind query.SeenKind, value string, limit int) (query.SeenHistory, error)
}

// Recorder ghi một dòng kiểm toán, bền rồi mới trả nil.
type Recorder interface {
	Record(ctx context.Context, e audit.Entry) error
}

// Denials nhận lần bị từ chối vì việc đòi là chủ trang, để ghi kiểm toán có trần; *audit.Folder cài nó. Không chặn
// người gọi.
type Denials interface {
	Denied(ctx context.Context, typed string, e audit.Entry)
}

// Config là thứ Service cần; mọi trường bắt buộc trừ Pages, Profiles, Users, và Seen khi không trang hồ sơ nào có ô
// "seen". Có Users thì phải có Denials.
type Config struct {
	Pages []Page
	// Profiles là trang hồ sơ (máy, người, IP): chạy y như trang thường nhưng không nằm trong danh sách trang, và chỉ
	// xem được qua Request.Profile (LLD 13 mục 3.7).
	Profiles []Page
	// Users là kho trang người dùng (ADR-0063). Nil: chỉ có trang đi kèm, không ai tạo được trang.
	Users   UserPages
	Denials Denials
	Reader  Reader
	Seen    SeenReader
	Audit   Recorder
	// Lane là số câu của dashboard chạy trên kho cùng lúc ở tiến trình này: làn nền, để trang không chiếm hết số câu
	// của tài khoản tìm (NFR-17).
	Lane    int
	Log     *slog.Logger
	Metrics prometheus.Registerer
}

// Service chạy ô cho một tiến trình api. An toàn khi dùng đồng thời. Người dựng gọi Close trước khi đóng kho.
type Service struct {
	cfg      Config
	pages    map[string]Page
	profiles map[string]Page
	m        metrics

	// base là context của mọi lần tính. Việc tính không dùng context của yêu cầu: người xem đóng tab thì câu vẫn chạy
	// tiếp cho những người đang chờ chung và cho lượt sau (LLD 11b mục 2.5).
	base context.Context //nolint:containedctx // context của cả vòng đời dịch vụ, huỷ ở Close, không phải của một lời gọi
	stop context.CancelFunc
	lane chan struct{}

	mu      sync.Mutex // giữ mọi trường dưới
	wg      sync.WaitGroup
	closed  bool
	cache   map[string]*slot
	pending int // lần tính đang chờ làn hay đang chạy
	bytes   int // tổng cỡ các bảng đang cất
}

// slot là những gì biết về một câu trên một khoảng, cho một dấu quyền.
type slot struct {
	flight *flight // khác nil khi có người đang tính: người sau chờ chung, không tính lại
	last   *result // lần tính gần nhất, được hay hỏng; dùng lại khi còn mới
	good   *result // lần gần nhất được, để hiện số cũ khi kho không trả lời
}

// flight là một lần tính đang chạy. done đóng sau khi res đã ghi, nên đọc res sau khi nhận từ done là an toàn mà không
// cần khoá.
type flight struct {
	done chan struct{}
	res  *result
}

// result là kết quả của một lần tính, không đổi sau khi tạo.
type result struct {
	at       time.Time // lúc khoảng thời gian được tính: "số lúc"
	done     time.Time // lúc tính xong, mốc cho freshFor
	from, to time.Time
	table    query.Table
	seen     *SeenInfo // khác nil ở kết quả của một ô "seen"
	code     string    // rỗng là được
	detail   string
	size     int // cỡ ước lượng của table
}

// New kiểm cấu hình, đăng ký metric. Chưa hỏi kho nào.
func New(cfg Config) (*Service, error) {
	if cfg.Reader == nil || cfg.Audit == nil || cfg.Lane < 1 || cfg.Log == nil || cfg.Metrics == nil {
		return nil, errors.New("dashboard: Reader, Audit, Lane, Log and Metrics are required")
	}
	if cfg.Users != nil && cfg.Denials == nil {
		return nil, errors.New("dashboard: Denials is required when users can have pages")
	}
	s := &Service{cfg: cfg, lane: make(chan struct{}, cfg.Lane), cache: map[string]*slot{}}
	var err error
	if s.pages, err = byID(cfg.Pages); err != nil {
		return nil, err
	}
	if s.profiles, err = byID(cfg.Profiles); err != nil {
		return nil, err
	}
	// Thiếu kho đọc lịch sử thì mọi ô "seen" hỏng lúc xem: nói ngay lúc dựng, như mọi phần thiếu khác.
	if cfg.Seen == nil && slices.ContainsFunc(cfg.Profiles, func(p Page) bool {
		return slices.ContainsFunc(p.Panels, func(spec PanelSpec) bool { return spec.Seen != nil })
	}) {
		return nil, errors.New("dashboard: Seen is required by the profile pages")
	}
	if err := s.m.register(cfg.Metrics); err != nil {
		return nil, err
	}
	s.base, s.stop = context.WithCancel(context.Background())
	return s, nil
}

// byID xếp các trang theo mã, hay lỗi khi hai trang trùng mã.
func byID(pages []Page) (map[string]Page, error) {
	out := make(map[string]Page, len(pages))
	for _, p := range pages {
		if _, dup := out[p.ID]; dup {
			return nil, fmt.Errorf("dashboard: page %q is given twice", p.ID)
		}
		out[p.ID] = p
	}
	return out, nil
}

// Close huỷ mọi lần tính đang chạy và chờ chúng xong. Sau Close, View chỉ còn trả kết quả đã cất. Gọi nhiều lần được.
func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.stop()
	s.wg.Wait()
}

// Pages trả mọi trang, sắp theo mã.
func (s *Service) Pages() []Page {
	out := make([]Page, 0, len(s.pages))
	for _, p := range s.pages {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Page) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// Request là một lượt xem trang. Earliest rỗng là "-24h", Latest rỗng là "now"; Vars là giá trị người xem chọn, biến
// vắng mặt là trống. Auto: trang tự hỏi lại theo đồng hồ, không phải người bấm. Profile: Page là mã một trang hồ sơ.
type Request struct {
	Page             string
	Profile          bool
	Earliest, Latest string
	Vars             map[string]string
	Auto             bool
}

// Result là một trang đã có số, hay đang tính.
type Result struct {
	Page             Page
	Earliest, Latest string            // đúng như yêu cầu, đã điền mặc định
	Vars             map[string]string // mọi biến của trang, kể cả trống
	Panels           []Panel           // cùng thứ tự với Page.Panels
	Access           Access            // người xem làm được gì với trang; zero ở trang hồ sơ
}

// State là tình trạng của một ô.
type State string

// Bốn tình trạng. Stale là số của một lần tính cũ, kèm giờ và, nếu lần tính mới hỏng, mã lỗi.
const (
	StateDone    State = "done"
	StateStale   State = "stale"
	StatePending State = "pending"
	StateFailed  State = "failed"
)

// Panel là một ô của Result. Bảng (Columns, Rows) dùng chung giữa những người xem: chỉ đọc.
type Panel struct {
	Spec  PanelSpec
	Query string      // câu dạng chuẩn sau khi thế biến
	Plan  *query.Plan // cây của Query, cho liên kết mở ô tìm kiếm; chỉ đọc
	State State

	Columns  []string
	Rows     [][]string
	At       time.Time // lúc số được tính; zero khi chưa có số
	From, To time.Time // khoảng số được tính trên đó
	Partial  []string  // các cờ query.Flag…

	ErrorCode, ErrorText string
	// Seen khác nil ở ô "seen" đã có số: những điều phải nói cạnh bảng.
	Seen *SeenInfo
}

// SeenInfo là phần chữ dưới ô "seen": lịch sử có từ lúc nào, và bảng có đủ không.
type SeenInfo struct {
	Since time.Time // zero: đang gom lịch sử
	More  bool      // còn địa chỉ ngoài những dòng đang hiện
	Gap   bool      // bảng từng đầy, lần đầu của vài khoá có thể muộn hơn thật
}

// Origin là nơi yêu cầu đến, cho kiểm toán.
type Origin struct {
	ClientIP  netip.Addr
	RequestID string
}

// viewDetail là chi tiết kiểm toán của một lượt xem: đủ để biết ai đã xem số gì, trên khoảng nào.
type viewDetail struct {
	Earliest string            `json:"earliest"`
	Latest   string            `json:"latest"`
	Vars     map[string]string `json:"vars,omitempty"`
	Queries  []string          `json:"queries,omitempty"`
	Hashes   []string          `json:"queries_sha256,omitempty"`
	Auto     bool              `json:"auto,omitempty"`
}

// View ghi kiểm toán rồi trả trang với số của mỗi ô, chờ nhiều nhất pageWait. Số tính theo quyền của by (người xem),
// kể cả ở trang do người khác viết: người viết chỉ chọn câu, không cho thêm quyền nào (T-90).
//
// Lỗi: ErrForbidden, ErrNoPage, *InputError, lỗi ghi kiểm toán (không ghi được thì không trả số nào), hay ctx bị huỷ.
// Lỗi của một ô không là lỗi của View: nó nằm ở ô đó.
func (s *Service) View(ctx context.Context, by auth.Principal, req Request, from Origin) (Result, error) {
	if !by.Allows(auth.EventsSearch) {
		return Result{}, ErrForbidden
	}
	var (
		page   Page
		access Access
		object = req.Page
	)
	if req.Profile {
		// Kiểm toán ghi "profiles/<loại>" để không lẫn với một trang bảng số trùng mã.
		object = "profiles/" + req.Page
		p, ok := s.profiles[req.Page]
		if !ok {
			return Result{}, ErrNoPage
		}
		page = p
	} else {
		p, st, err := s.open(ctx, by, req.Page)
		if err != nil {
			return Result{}, err
		}
		page, access = p, builtinAccess(p)
		if st != nil {
			access = accessOf(by, *st, p)
		}
	}
	vars, err := checkVars(page, req.Vars)
	if err != nil {
		return Result{}, err
	}
	earliest, latest := cmpOr(req.Earliest, defaultFrom), cmpOr(req.Latest, defaultTo)
	bounds, err := parseBounds(earliest, latest, time.Now())
	if err != nil {
		return Result{}, err
	}
	out := Result{Page: page, Earliest: earliest, Latest: latest, Vars: vars, Panels: make([]Panel, len(page.Panels)), Access: access}
	queries := make([]string, len(page.Panels))
	for i, spec := range page.Panels {
		out.Panels[i] = Panel{Spec: spec}
		if spec.Broken != "" {
			// Ô của trang đã lưu mà bản này không còn hiểu: hiện lỗi ở đúng ô đó, không chạy gì (LLD 14 mục 6).
			out.Panels[i].State, out.Panels[i].ErrorCode, out.Panels[i].ErrorText = StateFailed, CodeBadPanel, spec.Broken
			continue
		}
		if spec.Viz == VizAttack {
			// Ô này không đọc kho: Plan để nil nên vòng chạy câu dưới bỏ qua, và nơi hiển thị tự hỏi độ phủ theo quyền
			// người xem (internal/web). REST trả ô với "state": "done" và không có bảng.
			out.Panels[i].State = StateDone
			continue
		}
		if spec.Seen != nil {
			// Ô này không chạy câu: kiểm toán ghi loại tra, còn giá trị đã nằm trong Vars.
			queries[i] = "seen " + spec.Seen.Kind.String()
		} else {
			plan, err := query.CompileWith(spec.Query, vars, page.RequiredVars()...)
			if err != nil {
				// Tệp đã qua Load với biến trống, nên chỉ còn giá trị không hợp với trường mà ô này so.
				out.Panels[i].State, out.Panels[i].ErrorCode = StateFailed, CodeBadVariable
				out.Panels[i].ErrorText = "A variable value does not fit a field this panel compares"
				continue
			}
			out.Panels[i].Plan, out.Panels[i].Query = plan, plan.String()
			queries[i] = out.Panels[i].Query
		}
		// Lịch sử lần đầu thấy gom từ mọi nguồn, nên người chỉ đọc vài nguồn không được hỏi nó (T-89). Kiểm ở đây thay vì
		// để câu hỏng, để ô nói đúng lý do.
		plan := out.Panels[i].Plan
		if (spec.Seen != nil || plan.ReadsSeen()) && !search.SourcesOf(by).CoversEverySource() {
			out.Panels[i].State, out.Panels[i].ErrorCode = StateFailed, CodeNeedsAllSources
			out.Panels[i].ErrorText = "This panel needs permission to read every log source"
		}
	}

	if err := s.record(ctx, by, object, req, earliest, latest, vars, queries, from); err != nil {
		return Result{}, fmt.Errorf("record the dashboard view: %w", err)
	}

	scope, zone := search.ScopeKey(by), localtime.Zone(by.TimeZone)
	waits := make([]*flight, len(out.Panels))
	olds := make([]*result, len(out.Panels))
	for i := range out.Panels {
		p := &out.Panels[i]
		if p.State == StateFailed || p.Plan == nil && p.Spec.Seen == nil {
			continue
		}
		// Khoá gồm mọi thứ làm đổi kết quả: câu, khoảng như người xem viết, múi giờ (bin, hour()), và quyền.
		key := strings.Join([]string{p.Query, earliest, latest, zone.String(), scope}, "\x00")
		c := computation{by: by, plan: p.Plan, bounds: bounds, zone: zone, page: page.ID, panel: i}
		if seen := p.Spec.Seen; seen != nil {
			// Lịch sử không phụ thuộc khoảng giờ hay múi giờ của người xem.
			c.seen, c.value = seen, vars[seen.Var]
			key = strings.Join([]string{"seen", seen.Kind.String(), c.value, scope}, "\x00")
		}
		fresh, fl, old := s.ask(key, c)
		if fresh != nil {
			fill(p, fresh, old)
			continue
		}
		waits[i], olds[i] = fl, old
	}

	timer := time.NewTimer(pageWait)
	defer timer.Stop()
	expired := false
	for i, fl := range waits {
		if fl == nil {
			continue
		}
		// Kết quả đã xong được lấy trước khi xét hạn, để một ô xong rồi không hiện "đang tính" vì ô trước nó chậm.
		select {
		case <-fl.done:
		default:
			if !expired {
				select {
				case <-fl.done:
				case <-timer.C:
					expired = true
				case <-ctx.Done():
					return Result{}, ctx.Err()
				}
			}
		}
		select {
		case <-fl.done:
			fill(&out.Panels[i], fl.res, olds[i])
		default:
			fillPending(&out.Panels[i], olds[i])
		}
	}
	return out, nil
}

// cmpOr trả v, hay def khi v rỗng.
func cmpOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// timeBounds là hai mốc người xem chọn, chưa đổi thành giờ tuyệt đối: mỗi lần tính tự đổi theo "now" của nó.
type timeBounds struct{ earliest, latest query.Bound }

// parseBounds đọc hai mốc và kiểm khoảng không rỗng tại now.
func parseBounds(earliest, latest string, now time.Time) (timeBounds, error) {
	from, err := query.ParseBound(earliest)
	if err != nil {
		return timeBounds{}, &InputError{Param: "earliest", Msg: `must be RFC 3339, "now", or a time ago like -15m, -2h or -7d`}
	}
	to, err := query.ParseBound(latest)
	if err != nil {
		return timeBounds{}, &InputError{Param: "latest", Msg: `must be RFC 3339, "now", or a time ago like -15m, -2h or -7d`}
	}
	if !from.Resolve(now).Before(to.Resolve(now)) {
		return timeBounds{}, &InputError{Param: "earliest", Msg: "must be before latest"}
	}
	return timeBounds{earliest: from, latest: to}, nil
}

// checkVars trả mọi biến của trang kèm giá trị người xem chọn, sau khi kiểm: chỉ biến đã khai, biến bắt buộc phải có
// giá trị, UTF-8 không ký tự điều khiển, không quá maxValue, và đọc được thành hằng của trường biến khai. Kiểm ở đây để người xem nhận 400 rõ ràng
// thay vì cả loạt ô hỏng.
func checkVars(page Page, given map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(page.Vars))
	for _, v := range page.Vars {
		value := given[v.Name]
		if value == "" && v.Required {
			return nil, &InputError{Param: "var." + v.Name, Msg: "is required"}
		}
		if value != "" {
			switch {
			case len(value) > maxValue:
				return nil, &InputError{Param: "var." + v.Name, Msg: "is longer than 1 KiB"}
			case !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl):
				return nil, &InputError{Param: "var." + v.Name, Msg: "must be text without control characters"}
			}
			if err := query.ValidConstant(v.Field, value); err != nil {
				return nil, &InputError{Param: "var." + v.Name, Msg: "is not a value of " + v.Field.String()}
			}
		}
		out[v.Name] = value
	}
	for name := range given {
		if _, declared := out[name]; !declared {
			return nil, &InputError{Param: "var." + name, Msg: "this dashboard has no such variable"}
		}
	}
	return out, nil
}

// record ghi một dòng kiểm toán cho lượt xem, trước khi đọc bất cứ số nào (ADR-0020 "ghi cả câu tìm kiếm"). Chi tiết
// quá maxAuditDetail thì câu được thay bằng băm, để một trang nhiều ô dài vẫn xem được mà vẫn khớp được về sau.
func (s *Service) record(ctx context.Context, by auth.Principal, page string, req Request, earliest, latest string, vars map[string]string, queries []string, from Origin) error {
	set := map[string]string{}
	for k, v := range vars {
		if v != "" {
			set[k] = v
		}
	}
	detail := viewDetail{Earliest: earliest, Latest: latest, Vars: set, Queries: queries, Auto: req.Auto}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	if len(raw) > maxAuditDetail {
		detail.Queries, detail.Hashes = nil, hashes(queries)
	}
	return s.cfg.Audit.Record(ctx, audit.Entry{
		Actor: by.Actor, Action: ViewAction, Object: page, Result: audit.OK,
		ClientIP: from.ClientIP, RequestID: from.RequestID, Detail: detail,
	})
}

// hashes là băm SHA-256 của từng câu, dạng hex: thay cho câu khi chi tiết kiểm toán quá dài, mà vẫn khớp được câu in ra
// từ tệp trang của đúng bản phát hành.
func hashes(queries []string) []string {
	out := make([]string, len(queries))
	for i, q := range queries {
		sum := sha256.Sum256([]byte(q))
		out[i] = hex.EncodeToString(sum[:])
	}
	return out
}

// computation là thứ một lần tính cần, giữ riêng để goroutine tính không nhìn vào Result của yêu cầu.
type computation struct {
	by     auth.Principal
	plan   *query.Plan
	bounds timeBounds
	zone   *time.Location
	page   string
	panel  int
	// seen khác nil là ô tra lịch sử lần đầu thấy của value, không chạy plan.
	seen  *SeenSpec
	value string
}

// ask trả kết quả còn mới của khoá, hoặc chuyến tính mà người gọi phải chờ (đã có người tính, hay vừa khởi động ở
// đây). old là số cũ còn hiện được, hay nil. Đúng một trong fresh và fl khác nil.
//
// Đây là phần gộp yêu cầu trùng: người thứ hai hỏi cùng khoá thấy flight đang có và chờ chung kênh done của nó.
func (s *Service) ask(key string, c computation) (fresh *result, fl *flight, old *result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	sl := s.cache[key]
	if sl != nil && sl.good != nil && now.Sub(sl.good.done) <= keepFor {
		old = sl.good
	}
	switch {
	case sl != nil && sl.last != nil && now.Sub(sl.last.done) < freshFor:
		s.m.cache.WithLabelValues("hit").Inc()
		return sl.last, nil, old
	case sl != nil && sl.flight != nil:
		s.m.cache.WithLabelValues("join").Inc()
		return nil, sl.flight, old
	case s.closed || s.pending >= maxPending:
		return &result{at: now, done: now, code: CodeBusy, detail: "Too many panels are being computed: reload the page in a moment"}, nil, old
	}
	s.m.cache.WithLabelValues("miss").Inc()
	if sl == nil {
		sl = &slot{}
		s.cache[key] = sl
	}
	fl = &flight{done: make(chan struct{})}
	sl.flight = fl
	s.pending++
	s.wg.Go(func() { s.compute(key, c, fl) })
	return nil, fl, old
}

// compute chạy một lần tính, cất kết quả rồi đánh thức mọi người đang chờ.
func (s *Service) compute(key string, c computation, fl *flight) {
	ctx, cancel := context.WithTimeout(s.base, computeTimeout)
	defer cancel()
	res := s.run(ctx, c)

	s.mu.Lock()
	sl := s.cache[key] // lần tính đang chạy giữ mục này: evict bỏ qua mục có flight
	sl.flight, sl.last = nil, res
	if res.code == "" {
		if sl.good != nil {
			s.bytes -= sl.good.size
		}
		sl.good = res
		s.bytes += res.size
	}
	s.pending--
	s.evict(time.Now())
	s.m.bytes.Set(float64(s.bytes))
	s.mu.Unlock()

	fl.res = res
	close(fl.done)
}

// run chờ làn rồi chạy câu. Panic được bắt: đây là goroutine không có ai phía trên, nên một lỗi trong bộ tính sẽ làm
// chết cả tiến trình api thay vì một ô.
func (s *Service) run(ctx context.Context, c computation) (res *result) {
	log := s.cfg.Log.With(logging.KeyDashboard, c.page, logging.KeyPanel, c.panel+1)
	failed := func(code, detail string) *result {
		now := time.Now()
		s.m.runs.WithLabelValues("failed").Inc()
		return &result{at: now, done: now, code: code, detail: detail}
	}
	defer func() {
		if v := recover(); v != nil {
			log.ErrorContext(ctx, "dashboard panel panicked",
				logging.KeyPanicType, fmt.Sprintf("%T", v), logging.KeyStack, string(debug.Stack()))
			res = failed(search.CodeInternal, "The panel failed: tell the operator")
		}
	}()
	select {
	case s.lane <- struct{}{}:
	case <-ctx.Done():
		return failed(search.CodeLimitTime, "The panel waited too long for other panels to finish")
	}
	defer func() { <-s.lane }()

	start := time.Now()
	if c.seen != nil {
		history, err := s.cfg.Seen.SeenHistory(ctx, c.seen.Kind, c.value, maxSeenRows)
		s.m.seconds.Observe(time.Since(start).Seconds())
		switch {
		case err == nil:
			s.m.runs.WithLabelValues("done").Inc()
			table := seenTable(c.seen.Kind, history)
			info := &SeenInfo{Since: history.Since, More: history.More, Gap: history.Gap}
			return &result{at: start, done: time.Now(), table: table, seen: info, size: sizeOf(table)}
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return failed(search.CodeLimitTime, "The panel took longer than allowed")
		case errclass.Of(err) == errclass.Transient:
			return failed(search.CodeStoreUnavailable, "The event store could not be reached: reload the page")
		}
		if s.base.Err() == nil {
			log.ErrorContext(ctx, "dashboard panel failed", logging.KeyError, err)
		}
		return failed(search.CodeInternal, "The panel failed: tell the operator")
	}
	plan := c.plan.At(start, c.zone)
	r := plan.Range(query.TimeRange{From: c.bounds.earliest.Resolve(start), To: c.bounds.latest.Resolve(start)}, start)
	if !r.From.Before(r.To) {
		return failed(search.CodeInternal, "The time range of the panel is empty")
	}
	table, err := s.cfg.Reader.Read(ctx, c.by, plan, r)
	s.m.seconds.Observe(time.Since(start).Seconds())
	if err != nil {
		var re *search.ReadError
		if !errors.As(err, &re) {
			re = &search.ReadError{Code: search.CodeInternal, Detail: "The panel failed: tell the operator", Err: err}
		}
		if re.Code == search.CodeInternal && s.base.Err() == nil {
			log.ErrorContext(ctx, "dashboard panel failed", logging.KeyError, err)
		}
		return failed(re.Code, re.Detail)
	}
	if len(table.Rows) > maxRows {
		table.Rows = keep(table.Rows, plan)
		table.Partial = true
		if !slices.Contains(table.Flags, query.FlagStoredRows) {
			table.Flags = append(slices.Clip(table.Flags), query.FlagStoredRows)
		}
	}
	s.m.runs.WithLabelValues("done").Inc()
	table.Evidence = nil // trang chưa dùng, và nó giữ mã sự kiện của từng nhóm trong RAM
	return &result{at: start, done: time.Now(), from: r.From, to: r.To, table: table, size: sizeOf(table)}
}

// seenTable đổi lịch sử thành bảng của ô "seen": cột đầu là địa chỉ nguồn (chỉ với cặp người và địa chỉ), rồi giờ lần
// đầu và lần cuối viết UTC theo RFC 3339, để nơi hiển thị đổi sang múi của người xem.
func seenTable(kind query.SeenKind, history query.SeenHistory) query.Table {
	out := query.Table{Columns: []string{"first_seen", "last_seen"}}
	if kind == query.SeenUserIP {
		out.Columns = []string{query.FieldSrcIP.String(), "first_seen", "last_seen"}
	}
	for _, e := range history.Entries {
		row := []string{e.First.UTC().Format(time.RFC3339Nano), e.Last.UTC().Format(time.RFC3339Nano)}
		if kind == query.SeenUserIP {
			row = append([]string{e.Value}, row...)
		}
		out.Rows = append(out.Rows, row)
	}
	return out
}

// keep cắt một bảng còn maxRows dòng. timechart không lệnh sau xếp theo giờ tăng dần, nên giữ đuôi: cắt đầu danh sách
// là mất những ô gần hiện tại nhất, đúng phần người trực cần. Bảng khác giữ đầu, theo thứ tự câu đã xếp.
func keep(rows [][]string, plan *query.Plan) [][]string {
	if plan.Stats != nil && plan.Stats.Cmd == query.GatherTimechart && len(plan.Post) == 0 {
		return slices.Clone(rows[len(rows)-maxRows:])
	}
	return slices.Clone(rows[:maxRows])
}

// sizeOf ước lượng số byte một bảng giữ trong RAM: byte của chữ cộng phần đầu của mỗi chuỗi và mỗi dòng.
func sizeOf(t query.Table) int {
	n := 0
	for _, row := range t.Rows {
		n += 24
		for _, cell := range row {
			n += 16 + len(cell)
		}
	}
	for _, c := range t.Columns {
		n += 16 + len(c)
	}
	return n
}

// evict bỏ mục đã quá keepFor, rồi bỏ mục cũ nhất tới khi còn trong trần số mục và cỡ. Mục đang tính không bị bỏ.
// Người gọi giữ s.mu. Quét cả bản đồ: nhiều nhất maxEntries + maxPending mục.
func (s *Service) evict(now time.Time) {
	drop := func(key string, sl *slot) {
		if sl.good != nil {
			s.bytes -= sl.good.size
		}
		delete(s.cache, key)
	}
	for key, sl := range s.cache {
		if sl.flight == nil && now.Sub(sl.last.done) > keepFor {
			drop(key, sl)
		}
	}
	for len(s.cache) > maxEntries || s.bytes > maxBytes {
		oldest := ""
		for key, sl := range s.cache {
			if sl.flight == nil && (oldest == "" || sl.last.done.Before(s.cache[oldest].last.done)) {
				oldest = key
			}
		}
		if oldest == "" {
			return
		}
		drop(oldest, s.cache[oldest])
	}
}

// fill đặt kết quả của một lần tính vào ô. Lần tính hỏng vì kho (không tới được, quá giờ, bận) mà còn số cũ thì ô hiện
// số cũ kèm mã lỗi. Câu chạm trần thì không: số cũ tính trên ít dữ liệu hơn, dễ đọc nhầm là "vẫn thế".
func fill(p *Panel, res, old *result) {
	if res.code == "" {
		p.State = StateDone
		p.show(res)
		return
	}
	p.State, p.ErrorCode, p.ErrorText = StateFailed, res.code, res.detail
	switch res.code {
	case search.CodeStoreUnavailable, search.CodeLimitTime, CodeBusy:
		if old != nil {
			p.State = StateStale
			p.show(old)
		}
	}
}

// fillPending đặt ô chưa tính xong khi hết hạn chờ: số cũ nếu có, không thì "đang tính".
func fillPending(p *Panel, old *result) {
	if old == nil {
		p.State = StatePending
		return
	}
	p.State = StateStale
	p.show(old)
}

// show chép số của res vào ô.
func (p *Panel) show(res *result) {
	p.Columns, p.Rows, p.Partial = res.table.Columns, res.table.Rows, res.table.Flags
	p.At, p.From, p.To, p.Seen = res.at, res.from, res.to, res.seen
}
