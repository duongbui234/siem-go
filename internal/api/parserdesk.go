package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/contract"
)

// Bàn làm việc với parser cho trang "Parser" (LLD 11 mục 3.11). Đường của trang đòi sources.write (bảng Route kiểm); ở
// đây thêm điều kiện xem được mọi nguồn, như ghi nguồn: một parser đổi cách đọc log của mọi nguồn dùng nó.
//
// Gói này không import content hay normalize: nó khai ParserStore, app cài trên content.ParserStore, sáu cổng và đường
// chuẩn hoá, cùng những hàm mà siemctl gọi.

// Trần của một lần gửi. Tệp và mẫu như `siemctl parser add`; dòng thử đủ cho vài sự kiện XML của Windows.
const (
	MaxParserSource  = 64 << 10
	MaxParserSamples = 256 << 10
	MaxTrialText     = 64 << 10
	MaxTrialLines    = 20
)

// parserTimeout là hạn của một việc trên parser: sáu cổng tự chặn ở 10 giây, phần còn lại là đọc và ghi kho.
const parserTimeout = 30 * time.Second

// Tên các việc trên parser trong kiểm toán, đúng chữ siemctl ghi. parser.try không ghi gì vào bản cài nên không có dòng.
const (
	ActionParserAdd    = "parser.add"
	ActionParserUpdate = "parser.update"
	ActionParserTry    = "parser.try"
)

// ErrNoParser nói không có parser mang tên đó.
var ErrNoParser = errors.New("no such parser")

// ParserError là một tệp hay một lần lưu bị từ chối; Msg là lời cho người đã gửi, có thể chép chữ từ dòng mẫu của họ nên
// không ghi vào log. Conflict: từ chối vì thứ đang có trong kho, không phải vì tệp sai.
type ParserError struct {
	Msg      string
	Conflict bool
}

// Error cài error.
func (e *ParserError) Error() string { return e.Msg }

// ParserGate là kết quả một trong sáu cổng.
type ParserGate struct {
	Number   int
	Title    string
	Problems []string
	More     int // số lỗi không nằm trong Problems
	Note     string
}

// Passed báo cổng này đạt.
func (g ParserGate) Passed() bool { return len(g.Problems) == 0 }

// ParserInfo là một parser trong danh sách. Parser viết bằng Go không có tệp nên Gates rỗng.
type ParserInfo struct {
	Name, Version string
	Shipped       bool
	Revision      int // 0 với parser đi kèm
	UpdatedAt     time.Time
	Gates         []ParserGate
}

// Passed đếm số cổng đạt.
func (p ParserInfo) Passed() int {
	n := 0
	for _, g := range p.Gates {
		if g.Passed() {
			n++
		}
	}
	return n
}

// ParserDetail là một parser cùng tệp và dòng mẫu đang chạy.
type ParserDetail struct {
	ParserInfo
	Source, Samples string
}

// Hai giá trị của TrialResult.Skipped.
const (
	TrialDropped = "dropped" // bước drop của parser
	TrialSampled = "sampled" // bước sample của parser
)

// MaxTrialParts là số sự kiện nhiều nhất của một dòng được tách mà trang thử hiện ra: một dòng tách được tới 1.000 sự
// kiện, và một trang 20.000 khối không ai đọc.
const MaxTrialParts = 20

// TrialResult là kết quả thử một dòng, hay một sự kiện của một dòng được tách.
type TrialResult struct {
	// Part, Parts khác 0 khi dòng được tách: sự kiện thứ Part (từ 1) trong Parts sự kiện của dòng. Các mục của một dòng
	// đứng liền nhau và mang cùng Line.
	Part, Parts int
	Line        string // dòng đã gõ
	Event       string // sự kiện OCSF dạng JSON thụt lề; rỗng khi parser không giữ dòng
	Unmapped    string // các trường chưa có chỗ trong OCSF, JSON thụt lề; rỗng khi không có
	ParseError  string // khác rỗng là dòng thành Base Event
	Skipped     string // TrialDropped, TrialSampled, hay rỗng
	Panicked    bool
}

// ParserTrial là kết quả thử một tệp: sáu cổng trên mẫu của nó, và từng dòng thử.
type ParserTrial struct {
	Name, Version string // rỗng khi tệp không biên dịch được
	Gates         []ParserGate
	Lines         []TrialResult
}

// ParserInput là những gì người dùng gửi để thử.
type ParserInput struct {
	Source, Samples string
	Lines           string // mỗi dòng một dòng log
	Timezone        string // múi giờ của nguồn giả; rỗng là UTC
}

// ParserStore là phần parser mà bàn làm việc quản. Add và Update để lại dòng kiểm toán mang tên by trong cùng giao dịch,
// giống siemctl, và chỉ ghi tệp qua đủ sáu cổng. Lỗi người dùng gây ra là ErrNoParser hay *ParserError. Dùng đồng thời
// được.
type ParserStore interface {
	Parsers(ctx context.Context) ([]ParserInfo, error) // đi kèm trước, rồi của người vận hành, mỗi nhóm theo tên
	Parser(ctx context.Context, name string) (ParserDetail, error)
	Try(ctx context.Context, source, samples []byte, location *time.Location, lines [][]byte) (ParserTrial, error)
	Add(ctx context.Context, by Caller, source, samples []byte) (ParserInfo, error)
	// Update đòi tệp khai đúng id name.
	Update(ctx context.Context, by Caller, name string, source, samples []byte) (ParserInfo, error)
}

// ParserDesk làm các việc trên parser. Không giữ trạng thái nên dùng đồng thời được khi các phụ thuộc dùng đồng thời
// được. Mọi lỗi trả về là *Refused.
type ParserDesk struct {
	store   ParserStore
	denials Denials
}

// NewParserDesk trả bàn làm việc trên store.
func NewParserDesk(store ParserStore, denials Denials) *ParserDesk {
	return &ParserDesk{store: store, denials: denials}
}

// List trả mọi parser cùng kết quả cổng của bản đang chạy.
func (d *ParserDesk) List(ctx context.Context, by Caller) ([]ParserInfo, error) {
	var out []ParserInfo
	err := d.do(ctx, by, "parser.list", "", func(ctx context.Context) (err error) {
		out, err = d.store.Parsers(ctx)
		return err
	})
	return out, err
}

// Get trả parser name cùng tệp và mẫu của nó.
func (d *ParserDesk) Get(ctx context.Context, by Caller, name string) (ParserDetail, error) {
	var out ParserDetail
	err := d.do(ctx, by, "parser.show", name, func(ctx context.Context) (err error) {
		out, err = d.store.Parser(ctx, name)
		return err
	})
	return out, err
}

// Try chạy sáu cổng và thử các dòng, không ghi gì.
func (d *ParserDesk) Try(ctx context.Context, by Caller, in ParserInput) (ParserTrial, error) {
	var out ParserTrial
	err := d.do(ctx, by, ActionParserTry, "", func(ctx context.Context) error {
		source, samples, err := parserBytes(in.Source, in.Samples)
		if err != nil {
			return err
		}
		lines, err := trialLines(in.Lines)
		if err != nil {
			return err
		}
		zone := in.Timezone
		if zone == "" {
			zone = "UTC"
		}
		location, err := time.LoadLocation(zone)
		// "Local" là múi giờ của máy chạy siem-go, không phải thứ người dùng muốn nói tới.
		if err != nil || zone == "Local" || zone == "localtime" {
			return &ParserError{Msg: "the time zone must be an IANA name such as Asia/Ho_Chi_Minh"}
		}
		out, err = d.store.Try(ctx, source, samples, location, lines)
		return err
	})
	return out, err
}

// Add lưu một parser mới.
func (d *ParserDesk) Add(ctx context.Context, by Caller, source, samples string) (ParserInfo, error) {
	var out ParserInfo
	err := d.do(ctx, by, ActionParserAdd, "", func(ctx context.Context) error {
		src, smp, err := parserBytes(source, samples)
		if err != nil {
			return err
		}
		out, err = d.store.Add(ctx, by, src, smp)
		return err
	})
	return out, err
}

// Update lưu một bản mới của parser name.
func (d *ParserDesk) Update(ctx context.Context, by Caller, name, source, samples string) (ParserInfo, error) {
	var out ParserInfo
	err := d.do(ctx, by, ActionParserUpdate, name, func(ctx context.Context) error {
		src, smp, err := parserBytes(source, samples)
		if err != nil {
			return err
		}
		out, err = d.store.Update(ctx, by, name, src, smp)
		return err
	})
	return out, err
}

// do kiểm người gọi xem được mọi nguồn, đặt hạn, chạy fn và đổi lỗi của nó thành *Refused.
func (d *ParserDesk) do(ctx context.Context, by Caller, action, name string, fn func(context.Context) error) error {
	if !by.Scope.All() {
		return (&RuleDesk{denials: d.denials}).forbid(ctx, by, action, name, "Working with parsers needs access to every source")
	}
	ctx, cancel := context.WithTimeout(ctx, parserTimeout)
	defer cancel()
	if err := fn(ctx); err != nil {
		return refused(parserProblem(err))
	}
	return nil
}

// parserProblem đổi lỗi của kho parser thành phản hồi.
func parserProblem(err error) *apiError {
	var bad *ParserError
	switch {
	case errors.Is(err, ErrNoParser):
		return &apiError{status: http.StatusNotFound, kind: contract.ProblemNotFound, title: "No such parser"}
	case errors.As(err, &bad) && bad.Conflict:
		return &apiError{status: http.StatusConflict, kind: contract.ProblemConflict, title: "Nothing was changed", detail: bad.Msg}
	case errors.As(err, &bad):
		return badParameter(bad.Msg)
	}
	return storeFailure(err)
}

// parserBytes đổi chữ của form thành tệp và mẫu, từ chối cỡ quá trần. Trình duyệt gửi xuống dòng là "\r\n"; đổi về "\n"
// để tệp lưu từ web và từ siemctl giống nhau từng byte, nên lưu lại cùng nội dung không thành bản mới.
func parserBytes(source, samples string) ([]byte, []byte, error) {
	source, samples = strings.ReplaceAll(source, "\r\n", "\n"), strings.ReplaceAll(samples, "\r\n", "\n")
	if len(source) > MaxParserSource || len(samples) > MaxParserSamples {
		return nil, nil, &ParserError{Msg: "the parser file may be at most 64 KiB and its samples 256 KiB"}
	}
	if strings.TrimSpace(source) == "" {
		return nil, nil, &ParserError{Msg: "the parser file is empty"}
	}
	return []byte(source), []byte(samples), nil
}

// trialLines cắt ô dòng thử thành từng dòng, bỏ dòng trống.
func trialLines(text string) ([][]byte, error) {
	if len(text) > MaxTrialText {
		return nil, &ParserError{Msg: "the lines to try may be at most 64 KiB together"}
	}
	var out [][]byte
	for line := range strings.SplitSeq(text, "\n") {
		if line = strings.TrimSuffix(line, "\r"); strings.TrimSpace(line) != "" {
			out = append(out, []byte(line))
		}
	}
	if len(out) > MaxTrialLines {
		return nil, &ParserError{Msg: "try at most 20 lines at a time"}
	}
	return slices.Clip(out), nil
}
