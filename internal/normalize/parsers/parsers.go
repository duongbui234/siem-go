// Package parsers là hợp đồng giữa Normalizer và từng parser; Normalizer giữ bảng parser theo tên. syslog5424 và
// syslog3164 viết bằng Go ở gói con syslog; các loại log còn lại là tệp YAML trong content/parsers, do gói decl chạy
// (LLD 11).
package parsers

import (
	"context"
	"errors"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// ErrSyntax báo bản ghi không theo định dạng parser chờ. Normalizer biến nó thành Base Event
// với parse_error "syntax"; lỗi khác của parser cũng thành Base Event, vì
// thử lại cùng byte sẽ lỗi y hệt (nhóm Data, quy-tac-code mục 3).
var ErrSyntax = errors.New("syntax")

// ErrDropped và ErrSampled báo parser cố ý không ra sự kiện cho dòng này: ca khớp có bước drop, hay bước sample loại
// dòng. Đây không phải lỗi của dòng: Normalizer đếm rồi đi tiếp, không tạo Base Event.
var (
	ErrDropped = errors.New("dropped by the parser")
	ErrSampled = errors.New("sampled out by the parser")
)

// ErrSplitLimit báo một dòng có split_array vượt trần của việc tách (quá nhiều phần tử, phần ngoài mảng quá lớn, hay
// mảng rỗng). Cả dòng thành một Base Event parse_error "split_limit" (ADR-0057).
var ErrSplitLimit = errors.New("split_limit")

// Part là một sự kiện tách ra từ một dòng (ADR-0057).
type Part struct {
	Raw   []byte     // đoạn của Input.Payload là phần tử này, không sao chép; cả dòng khi Err là ErrSplitLimit
	Event ocsf.Event // như Parse trả cho một dòng: khi Err khác nil thì chỉ mang phần header đã đọc
	Err   error      // lỗi của riêng phần này: ErrSyntax, ErrDropped, ErrSampled hay ErrSplitLimit
}

// Splitter là parser có split_array: một dòng thành nhiều sự kiện.
type Splitter interface {
	// Split trả ok = false khi dòng này không tách được (parser không khai split_array, dòng không đọc được, hay trường
	// khai không có hoặc không phải mảng): người gọi gọi Parse như thường, và Parse nói dòng hỏng ở đâu. ok = true thì
	// parts có ít nhất một phần. sample trả số của bước sample cho phần tử thứ index (từ 0), lấy từ mã sự kiện con nên
	// đọc lại Kafka giữ đúng những phần tử cũ.
	Split(ctx context.Context, in Input, sample func(index int) uint32) (parts []Part, ok bool)
}

// Format là dạng đầu vào một parser đọc được. Nó quyết định Normalizer có bóc vỏ JSON mà bộ
// chuyển log bọc quanh dòng gốc hay không (ADR-0040).
type Format int

// Bắt đầu từ 1: giá trị 0 là "chưa khai", và không bóc gì.
const (
	Text Format = iota + 1 // một dòng chữ: syslog, sshd
	JSON                   // cả đối tượng JSON
)

// Input là thứ parser được đọc. Không có nguồn hay định danh: parser không có chỗ
// nào để ghi vào trường hệ thống (T-19).
type Input struct {
	Payload    logging.RawLine // bản ghi gốc, tự che khi vào slog hay fmt (T-17); parser chỉ đọc, không giữ lại sau Parse
	Location   *time.Location  // múi giờ cấu hình của nguồn, cho định dạng không có múi giờ
	ReceivedAt time.Time       // lúc gateway nhận, để suy năm của RFC 3164
	// Sample là số cố định của dòng cho bước sample: hai lần đọc cùng một bản ghi cho cùng số, nên đọc lại Kafka giữ
	// đúng những dòng cũ. Parser không thấy định danh của sự kiện, chỉ 32 bit này. 0 thì luôn được giữ.
	Sample uint32
}

// File là tệp YAML của một parser do người vận hành thêm: tên (id trong tệp) và nội dung. Kiểu nằm ở gói này để kho
// PostgreSQL (internal/content) và Normalizer nói chung một thứ mà không import nhau.
type File struct {
	Name   string `json:"name"`
	Source string `json:"source"`
}

// Parser biến một bản ghi thành sự kiện OCSF. Parse không giữ trạng thái giữa các lần gọi.
//
// Khi Parse trả lỗi, Event vẫn có thể mang phần đã đọc được trước chỗ hỏng (Time,
// Device.Hostname của header syslog), để Base Event không mất thông tin đó.
type Parser interface {
	Name() string    // ví dụ "sshd"; khớp giá trị parser của nguồn trong bảng nguồn
	Version() string // semver; đổi đầu ra là tăng minor trở lên và đổi golden cùng commit
	Format() Format  // dạng đầu vào parser chờ
	Parse(ctx context.Context, in Input) (ocsf.Event, error)
}

// Masker là parser có bước mask của riêng nó. Normalizer gọi Mask trên dòng thô trước khi đưa dòng cho Parse, để
// raw_data và mọi trường đều là bản đã che.
type Masker interface {
	Mask(line []byte) ([]byte, bool)
}

// UnixMilli đổi thời điểm sang mili giây epoch của OCSF; thời điểm zero thành 0 để
// Normalizer biết nguồn không ghi thời gian và dùng received_at.
func UnixMilli(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}
