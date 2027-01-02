package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Bàn làm việc với nguồn (LLD 09 mục 3.10). REST (sources.go) và trang của gói web cùng đi qua đây. Quyền theo đường
// (sources.read, sources.write) do bảng Route kiểm; ở đây là phạm vi nguồn: đọc chỉ thấy nguồn của mình, ghi đòi mọi
// nguồn.
//
// Gói này không import gói source: nó khai SourceStore, app cài trên source.Store, cùng hàm mà siemctl gọi.

// SourceErrorsWithin là quãng mà số sự kiện hỏng của một nguồn nhìn lại.
const SourceErrorsWithin = 24 * time.Hour

// Hai cổng syslog không mã hoá mà một địa chỉ được khai cho (LLD 10 mục 3.11), đúng chữ của gói source; bài ở app so hai
// bên.
const (
	ChannelSyslogTCP = "syslog_tcp"
	ChannelSyslogUDP = "syslog_udp"
)

// Tên các việc trên nguồn trong kiểm toán. app ghi dòng bằng tên của gói source; bài ở app so hai bên.
const (
	ActionSourceCreate = "source.create"
	ActionSourceUpdate = "source.update"
	ActionTokenCreate  = "token.create"
	ActionTokenRevoke  = "token.revoke"
	// ActionAddressAdd, ActionAddressRemove là khai và bỏ khai địa chỉ syslog không mã hoá.
	ActionAddressAdd    = "address.add"
	ActionAddressRemove = "address.remove"
)

// Lỗi mà SourceStore trả cho những tình huống người dùng gây ra được.
var (
	ErrNoSource     = errors.New("no such source")
	ErrNoIdentity   = errors.New("no such token of this source")
	ErrSourceExists = errors.New("a source with this name already exists")
	// ErrSourceStale: số danh tính không còn như lúc form được mở, tức form đã được gửi rồi hay người khác vừa cấp.
	ErrSourceStale = errors.New("a token was created meanwhile")
	ErrSourceLimit = errors.New("the limit of sources, tokens or addresses is reached")
	// ErrNoAddress: nguồn này không có dải đó trên cổng đó.
	ErrNoAddress = errors.New("no such address of this source")
	// ErrAddressExists: dải đó đã được khai trên cổng đó, cho nguồn này hay nguồn khác.
	ErrAddressExists = errors.New("this range is already declared on this port")
)

// SourceError là một giá trị bị kho từ chối; Msg là câu tiếng Anh cho người dùng.
type SourceError struct{ Field, Msg string }

// Error cài error.
func (e *SourceError) Error() string { return e.Field + ": " + e.Msg }

// SourceSettings là phần người dùng đặt được của một nguồn.
type SourceSettings struct {
	ID           string
	Parser       string
	Timezone     string
	StorageClass int
	SilentAfter  time.Duration // 0 là không canh im lặng
	NoMask       bool          // tắt che mật khẩu và token; giá trị zero là che (T-39)
	// MaxBytesPerSecond là hạn mức byte mỗi giây sau giải nén (ADR-0068). 0 lúc tạo là hạn mức có sẵn.
	MaxBytesPerSecond int64
}

// SourceIdentity là một token hay chứng chỉ của nguồn, gọi bằng mã ngắn. Kho không giữ token nên không có gì để lộ.
type SourceIdentity struct {
	Kind      string     `json:"kind"` // "token" hay "cert"
	ID        string     `json:"id"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// SourceAddress là một dải địa chỉ đã khai cho syslog không mã hoá của nguồn: một danh tính YẾU (ADR-0023).
type SourceAddress struct {
	Channel   string    `json:"channel"` // ChannelSyslogTCP hay ChannelSyslogUDP
	CIDR      string    `json:"cidr"`
	CreatedAt time.Time `json:"created_at"`
	// Encrypted luôn false: cổng syslog thường không mã hoá được. Nói ra trong phản hồi để công cụ đọc API không phải
	// biết điều đó từ tên cổng.
	Encrypted bool `json:"encrypted"`
}

// UndeclaredSender là một địa chỉ đang gửi tới cổng Channel mà chưa được khai; bản ghi của nó bị bỏ (T-35).
type UndeclaredSender struct {
	Channel  string
	Address  string
	LastSeen time.Time
	Dropped  int64 // số kết nối TCP bị đóng, hay số gói UDP bị bỏ
}

// SourceRecord là một nguồn như kho giữ, kèm những gì đã đếm được về nó.
type SourceRecord struct {
	SourceSettings
	CreatedAt  time.Time
	Identities []SourceIdentity
	LastSeen   *time.Time // giờ nhận của log mới nhất đã vào kho, chậm tối đa một nhịp của jobs; nil là chưa gửi
	// Batches và Unnamed là số lô HTTP bảy ngày gần nhất, và trong đó bao nhiêu lô không có Idempotency-Key.
	Batches, Unnamed int64
	// Dropped và Sampled là số dòng parser cố ý không giữ trong bảy ngày: bước drop và bước sample.
	Dropped, Sampled int64
	// Addresses là dải địa chỉ đã khai cho syslog không mã hoá; rỗng là nguồn chỉ có danh tính mạnh.
	Addresses []SourceAddress
	// Format là trạng thái định dạng mà việc format-check của jobs ghi (LLD 11e mục 5.3), rỗng khi chưa xét; FormatBad là
	// nó cần người xem.
	Format    string
	FormatBad bool
	// QuotaHits là số lần chạm hạn mức trong 24 giờ; QuotaDropped là số gói syslog UDP đã mất vì nó.
	QuotaHits, QuotaDropped int64
}

// SourceOptions là những giá trị một form tạo nguồn được chọn.
type SourceOptions struct {
	Parsers            []string
	Classes            map[int]int // lớp thời hạn → số ngày giữ
	DefaultSilentAfter time.Duration
	// DefaultMaxBytesPerSecond là hạn mức của nguồn không khai số nào.
	DefaultMaxBytesPerSecond int64
}

// SourceStore là kho nguồn mà bàn làm việc quản. Mọi việc ghi để lại dòng kiểm toán mang tên by trong cùng giao dịch,
// giống siemctl. Dùng đồng thời được.
type SourceStore interface {
	Options(ctx context.Context) (SourceOptions, error)
	Sources(ctx context.Context) ([]SourceRecord, error) // mọi nguồn, theo tên
	Create(ctx context.Context, by Caller, in SourceSettings) error
	// Update ghi những trường của in khác was; trường người dùng không đụng tới giữ giá trị đang có trong kho.
	Update(ctx context.Context, by Caller, was, in SourceSettings) error
	// CreateToken cấp một token cho nguồn khi nguồn đang có đúng have danh tính. Lỗi pgdb.ErrCommitUnknown đi kèm
	// token: không biết đã ghi hay chưa, và nếu đã ghi mà không hiện thì không ai lấy lại được nó.
	CreateToken(ctx context.Context, by Caller, sourceID string, have int) (token, id string, err error)
	RevokeToken(ctx context.Context, by Caller, sourceID, id string) error
	// AddAddress khai cidr (một địa chỉ hay một dải, chữ người gõ) trên cổng channel cho nguồn. Chữ không đọc được,
	// dải quá rộng hay cổng lạ là *SourceError.
	AddAddress(ctx context.Context, by Caller, sourceID, channel, cidr string) error
	RemoveAddress(ctx context.Context, by Caller, sourceID, channel, cidr string) error
	// Undeclared trả địa chỉ đang gửi mà chưa được khai, mới nhất trước.
	Undeclared(ctx context.Context) ([]UndeclaredSender, error)
	// WeakSources trả mã mọi nguồn có ít nhất một địa chỉ đã khai, tức nhận cả danh tính yếu.
	WeakSources(ctx context.Context) ([]string, error)
}

// SourceErrorCount là số sự kiện, số sự kiện hỏng và số sự kiện chưa có lớp OCSF của một nguồn trong SourceErrorsWithin.
type SourceErrorCount struct {
	Events, Broken uint64
	NoClass        uint64 // đọc được mà chưa có lớp (ADR-0050); không phải lỗi
	Kind           string // loại hỏng hay gặp nhất; rỗng khi không có cái nào hỏng
	LineBytes      uint32 // cỡ gốc trung bình của một dòng; 0 khi không biết
}

// SourceErrorsFunc đếm sự kiện hỏng của mọi nguồn trong quãng within; nguồn không có sự kiện nào thì vắng mặt.
type SourceErrorsFunc func(ctx context.Context, within time.Duration) (map[string]SourceErrorCount, error)

// SourceInfo là một nguồn trong phản hồi và trên trang. Thêm trường JSON được, đổi hay bỏ trường thì sang /v2.
type SourceInfo struct {
	ID           string           `json:"id"`
	Parser       string           `json:"parser"`
	Timezone     string           `json:"timezone"`
	StorageClass int              `json:"storage_class"`
	SilentAfter  string           `json:"silent_after,omitempty"` // vắng là không canh
	MaskSecrets  bool             `json:"mask_secrets"`           // che mật khẩu và token trước khi lưu
	CreatedAt    time.Time        `json:"created_at"`
	Identities   []SourceIdentity `json:"identities"`
	LastSeen     *time.Time       `json:"last_seen,omitempty"`
	Batches      int64            `json:"batches_7d"`
	Unnamed      int64            `json:"unnamed_batches_7d"`
	Dropped      int64            `json:"dropped_lines_7d"`     // bước drop của parser
	Sampled      int64            `json:"sampled_out_lines_7d"` // bước sample của parser loại
	// MaxBytesPerSecond là hạn mức; ApproxEPS là nó đổi ra sự kiện mỗi giây, ước chừng theo cỡ dòng trung bình.
	MaxBytesPerSecond int64 `json:"max_bytes_per_second"`
	ApproxEPS         int64 `json:"approx_eps"`
	QuotaHits         int64 `json:"quota_hits_24h"`
	QuotaDropped      int64 `json:"quota_dropped_24h"` // gói syslog UDP đã mất vì quá hạn mức
	// Errors vắng khi không hỏi được kho sự kiện.
	Errors *SourceErrorInfo `json:"errors_24h,omitempty"`
	// Addresses và WeakIdentity chỉ có khi nguồn khai địa chỉ syslog không mã hoá: khi đó sự kiện của nó có thể mang
	// danh tính yếu (source_auth = address).
	Addresses    []SourceAddress `json:"addresses,omitempty"`
	WeakIdentity bool            `json:"weak_identity,omitempty"`

	Silent time.Duration `json:"-"` // SilentAfter dạng số, cho trang
	// Format, FormatBad chỉ cho trang: thêm vào JSON là đổi hợp đồng REST, việc đó chưa ai cần.
	Format    string `json:"-"`
	FormatBad bool   `json:"-"`
}

// SourceErrorInfo là số sự kiện hỏng và chưa có lớp trong phản hồi. NoClass luôn có mặt, kể cả khi bằng 0.
type SourceErrorInfo struct {
	Events  uint64 `json:"events"`
	Broken  uint64 `json:"broken"`
	NoClass uint64 `json:"no_class"`
	Kind    string `json:"kind,omitempty"`
}

// SourceDesk làm các việc trên nguồn. Không giữ trạng thái nên dùng đồng thời được khi các phụ thuộc dùng đồng thời
// được. Mọi lỗi trả về là *Refused.
type SourceDesk struct {
	store   SourceStore
	errors  SourceErrorsFunc // nil: không đếm sự kiện hỏng
	line    int              // cỡ một dòng log khi chưa đo được của nguồn, byte
	denials Denials
}

// NewSourceDesk trả bàn làm việc trên store. errs nil thì không hiện số sự kiện hỏng. lineBytes là cỡ dòng log mà bản cài
// khai (install.design_log_bytes), dùng để ước số sự kiện mỗi giây của nguồn chưa gửi gì.
func NewSourceDesk(store SourceStore, errs SourceErrorsFunc, lineBytes int, denials Denials) *SourceDesk {
	return &SourceDesk{store: store, errors: errs, line: lineBytes, denials: denials}
}

// approxEPS đổi hạn mức limit byte mỗi giây ra số sự kiện mỗi giây khi một dòng dài trung bình line byte, làm tròn hai chữ
// số có nghĩa: 3000000 và 290 là 10000, không phải 10344, vì cỡ dòng chỉ là số trung bình và viết đủ chữ số là hứa quá. line
// không dương thì trả 0, tức không biết.
func approxEPS(limit int64, line int) int64 {
	if line <= 0 {
		return 0
	}
	n, unit := limit/int64(line), int64(1)
	for n >= 100*unit {
		unit *= 10
	}
	return (n + unit/2) / unit * unit
}

// Options trả những giá trị form tạo nguồn được chọn.
func (d *SourceDesk) Options(ctx context.Context) (SourceOptions, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	out, err := d.store.Options(ctx)
	if err != nil {
		return SourceOptions{}, refused(storeFailure(err))
	}
	return out, nil
}

// List trả các nguồn trong phạm vi của by, theo tên. Kho sự kiện không trả lời thì danh sách vẫn ra, chỉ thiếu số hỏng:
// lúc kho hỏng chính là lúc người ta cần mở trang này.
func (d *SourceDesk) List(ctx context.Context, by Caller) ([]SourceInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	records, err := d.store.Sources(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	records = slices.DeleteFunc(slices.Clone(records), func(r SourceRecord) bool { return !by.Scope.Covers([]string{r.ID}) })
	var broken map[string]SourceErrorCount
	if d.errors != nil && len(records) > 0 {
		// Lỗi ở đây đã được kho sự kiện đếm và báo lên /readyz; trang nói "không đếm được".
		if broken, err = d.errors(ctx, SourceErrorsWithin); err != nil {
			broken = nil
		} else if broken == nil {
			broken = map[string]SourceErrorCount{}
		}
	}
	out := make([]SourceInfo, len(records))
	for i, r := range records {
		out[i] = SourceInfo{
			ID: r.ID, Parser: r.Parser, Timezone: r.Timezone, StorageClass: r.StorageClass, CreatedAt: r.CreatedAt.UTC(),
			Identities: append([]SourceIdentity{}, r.Identities...), LastSeen: r.LastSeen, Batches: r.Batches, Unnamed: r.Unnamed,
			Dropped: r.Dropped, Sampled: r.Sampled, Format: r.Format, FormatBad: r.FormatBad,
			Silent: r.SilentAfter, Addresses: r.Addresses, WeakIdentity: len(r.Addresses) > 0, MaskSecrets: !r.NoMask,
			MaxBytesPerSecond: r.MaxBytesPerSecond, QuotaHits: r.QuotaHits, QuotaDropped: r.QuotaDropped,
		}
		line := d.line
		if measured := broken[r.ID].LineBytes; measured > 0 { // broken nil, hay nguồn chưa gửi gì, đều cho 0
			line = int(measured)
		}
		out[i].ApproxEPS = approxEPS(r.MaxBytesPerSecond, line)
		if r.SilentAfter > 0 {
			out[i].SilentAfter = r.SilentAfter.String()
		}
		if broken != nil {
			b := broken[r.ID]
			out[i].Errors = &SourceErrorInfo{Events: b.Events, Broken: b.Broken, NoClass: b.NoClass, Kind: b.Kind}
		}
	}
	return out, nil
}

// Get trả nguồn id. Không có, hay ngoài phạm vi của by, đều là 404: không lộ là có nguồn đó.
func (d *SourceDesk) Get(ctx context.Context, by Caller, id string) (SourceInfo, error) {
	list, err := d.List(ctx, by)
	if err != nil {
		return SourceInfo{}, err
	}
	i := slices.IndexFunc(list, func(s SourceInfo) bool { return s.ID == id })
	if i < 0 {
		return SourceInfo{}, refused(sourceProblem(ErrNoSource))
	}
	return list[i], nil
}

// Create tạo một nguồn. in.Timezone rỗng là UTC.
func (d *SourceDesk) Create(ctx context.Context, by Caller, in SourceSettings) error {
	if in.Timezone == "" {
		in.Timezone = "UTC"
	}
	return d.write(ctx, by, ActionSourceCreate, in.ID, func(ctx context.Context) error { return d.store.Create(ctx, by, in) })
}

// Update sửa nguồn in.ID: was là giá trị form đã hiện cho người dùng, in là giá trị họ gửi.
func (d *SourceDesk) Update(ctx context.Context, by Caller, was, in SourceSettings) error {
	return d.write(ctx, by, ActionSourceUpdate, in.ID, func(ctx context.Context) error {
		return d.store.Update(ctx, by, was, in)
	})
}

// CreateToken cấp một token cho nguồn id đang có đúng have danh tính, và trả nó đúng một lần. token khác rỗng kèm lỗi
// nghĩa là không biết đã ghi hay chưa.
func (d *SourceDesk) CreateToken(ctx context.Context, by Caller, id string, have int) (token, short string, err error) {
	err = d.write(ctx, by, ActionTokenCreate, id, func(ctx context.Context) error {
		token, short, err = d.store.CreateToken(ctx, by, id, have)
		return err
	})
	if err != nil {
		if refusal, ok := errors.AsType[*Refused](err); !ok || !errors.Is(refusal.problem.cause, pgdb.ErrCommitUnknown) {
			token, short = "", ""
		}
	}
	return token, short, err
}

// RevokeToken thu hồi token có mã ngắn short của nguồn id; thu hồi lần nữa không đổi gì.
func (d *SourceDesk) RevokeToken(ctx context.Context, by Caller, id, short string) error {
	return d.write(ctx, by, ActionTokenRevoke, id, func(ctx context.Context) error {
		return d.store.RevokeToken(ctx, by, id, short)
	})
}

// AddAddress khai địa chỉ cidr trên cổng channel cho nguồn id.
func (d *SourceDesk) AddAddress(ctx context.Context, by Caller, id, channel, cidr string) error {
	return d.write(ctx, by, ActionAddressAdd, id, func(ctx context.Context) error {
		return d.store.AddAddress(ctx, by, id, channel, cidr)
	})
}

// RemoveAddress bỏ khai dải cidr trên cổng channel của nguồn id.
func (d *SourceDesk) RemoveAddress(ctx context.Context, by Caller, id, channel, cidr string) error {
	return d.write(ctx, by, ActionAddressRemove, id, func(ctx context.Context) error {
		return d.store.RemoveAddress(ctx, by, id, channel, cidr)
	})
}

// Undeclared trả địa chỉ đang gửi mà chưa được khai. Chúng chưa thuộc nguồn nào, nên chỉ người xem mọi nguồn thấy;
// người khác nhận nil, không lỗi.
func (d *SourceDesk) Undeclared(ctx context.Context, by Caller) ([]UndeclaredSender, error) {
	if !by.Scope.All() {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	out, err := d.store.Undeclared(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	return out, nil
}

// Weak trả những nguồn trong ids (và trong phạm vi của by) có khai địa chỉ, theo thứ tự của ids: trang cảnh báo dùng
// nó để gắn nhãn danh tính yếu. Một câu nhẹ thay vì List, vì trang cảnh báo không cần số lô hay số sự kiện hỏng.
func (d *SourceDesk) Weak(ctx context.Context, by Caller, ids []string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	weak, err := d.store.WeakSources(ctx)
	if err != nil {
		return nil, refused(storeFailure(err))
	}
	var out []string
	for _, id := range ids {
		if slices.Contains(weak, id) && by.Scope.Covers([]string{id}) {
			out = append(out, id)
		}
	}
	return out, nil
}

// write chạy một việc ghi: đòi by xem được mọi nguồn, đặt hạn, và đổi lỗi của kho thành lời từ chối.
func (d *SourceDesk) write(ctx context.Context, by Caller, action, id string, fn func(context.Context) error) error {
	if !by.Scope.All() {
		return (&RuleDesk{denials: d.denials}).forbid(ctx, by, action, id,
			"Changing sources, tokens and addresses needs access to every source")
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if err := fn(ctx); err != nil {
		return refused(sourceProblem(err))
	}
	return nil
}

// sourceProblem đổi lỗi của kho nguồn thành phản hồi.
func sourceProblem(err error) *apiError {
	var bad *SourceError
	// missing và conflict dựng 404 và 409 của nguồn.
	missing := func(title string) *apiError {
		return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: title}
	}
	// cause đi kèm để trang hỏi được errors.Is, ví dụ form cấp token đã gửi rồi; chỉ 5xx mới ghi nó vào log.
	conflict := func() *apiError {
		return &apiError{
			status: http.StatusConflict, kind: contract.ProblemConflict, title: "Nothing was changed", detail: err.Error(), cause: err,
		}
	}
	switch {
	case errors.As(err, &bad):
		return badParameter(bad.Error())
	case errors.Is(err, ErrNoSource):
		return missing("No such source")
	case errors.Is(err, ErrNoIdentity):
		return missing("No such token")
	case errors.Is(err, ErrNoAddress):
		return missing("No such address")
	case errors.Is(err, ErrSourceExists), errors.Is(err, ErrSourceStale), errors.Is(err, ErrSourceLimit),
		errors.Is(err, ErrAddressExists):
		return conflict()
	case errors.Is(err, pgdb.ErrCommitUnknown):
		return unavailable(err)
	}
	return storeFailure(err)
}
