// Package logging là phần dùng chung để log an toàn (quy-tac-code mục 4).
//
// Bí mật đọc từ cấu hình mang kiểu Secret, tự che khi đi vào slog hay fmt (T-17). RawLine làm cùng
// việc cho nội dung log, nhưng đường ống chưa giữ nội dung bằng kiểu đó (TD-34): hiện nội dung không
// lọt ra vì không lệnh log nào nhận payload, và bài quét đầu ra ở internal/e2e canh điều đó. Khoá
// thuộc tính là hằng ở đây để log của mọi target dùng cùng tên.
package logging

import (
	"io"
	"log/slog"
	"strconv"
)

// Khoá thuộc tính log dùng chung (snake_case, sloglint no-raw-keys).
const (
	KeyTarget      = "target"      // tên target đang ghi log
	KeyInstanceID  = "instance_id" // UUIDv7 sinh khi tiến trình khởi động
	KeyError       = "error"
	KeyRecord      = "record" // giá trị RawLine
	KeyToken       = "token"  // giá trị Secret
	KeyConfig      = "config"
	KeyAddr        = "addr"
	KeyDuration    = "duration"
	KeyDelay       = "delay"   // khoảng vẫn nhận việc sau khi bắt đầu tắt
	KeyLen         = "len"     // độ dài byte của RawLine
	KeyContent     = "content" // chỗ của nội dung đã che
	KeyParser      = "parser"  // tên parser của Normalizer
	KeyTopic       = "topic"
	KeyPartition   = "partition"
	KeyOffset      = "offset"
	KeyStack       = "stack" // stack của panic đã chặn; không chứa giá trị panic (T-17)
	KeyCount       = "count"
	KeyPrevious    = "previous" // giá trị ngay trước khi đổi, đi cùng KeyCount
	KeySourceID    = "source_id"
	KeyConnection  = "connection_id" // UUIDv7 của một kết nối syslog, cùng giá trị trong bản ghi
	KeyRecordIndex = "record_index"  // thứ tự của bản ghi trên kết nối, đếm từ 0
	KeyReason      = "reason"        // lý do từ chối, cùng giá trị với nhãn reason của metric
	KeyChannel     = "channel"       // tên kênh gửi, do người vận hành đặt
	KeyIdentity    = "identity"      // 12 ký tự hex đầu SHA-256 của token hay chứng chỉ, không phải bí mật
	KeyFile        = "file"          // tệp migration vừa áp hay gỡ (siemctl migrate)
	KeyRequestID   = "request_id"    // mã yêu cầu REST, cùng giá trị với header X-Request-Id
	KeyStatus      = "status"        // mã trạng thái HTTP của phản hồi
	KeyDependency  = "dependency"    // phụ thuộc đang lỗi: clickhouse, kafka
	KeyRetryIn     = "retry_in"      // chờ trước lần thử kế tiếp
	KeyFirstOffset = "first_offset"
	KeyLastOffset  = "last_offset"
	KeyInstallID   = "install_id"
	KeyExceptionID = "exception_id"    // mã ngoại lệ của luật, không phải điều kiện của nó
	KeyProfile     = "install_profile" // single, lab hay cluster
	KeyDesignEPS   = "design_eps"      // tải thiết kế, sự kiện mỗi giây
	KeyLogBytes    = "design_log_bytes"
	KeyTopicPrefix = "topic_prefix"
	KeyNote        = "note"           // câu người vận hành cần biết về cách cài này
	KeyEnvVars     = "env_vars"       // tên biến môi trường, không bao giờ giá trị
	KeySnapshot    = "snapshot"       // tên bản chụp, ví dụ sources
	KeyLine        = "line"           // số dòng trong một tệp, đếm từ 1
	KeyBytes       = "bytes"          // một cỡ tính bằng byte, ví dụ bộ đệm nhận thật
	KeyBatch       = "batch"          // mã lô của một yêu cầu POST /ingest, do nguồn đặt hoặc siem-go sinh
	KeyTLS         = "tls"            // cổng đang nghe có chạy TLS không
	KeyProxies     = "proxies"        // số máy cân bằng tải đã khai ở trusted_proxies của cổng đang nghe
	KeyNotAfter    = "not_after"      // hạn của chứng chỉ máy chủ đang dùng
	KeyRoute       = "route"          // mẫu đường REST đã khớp, từ bảng đường
	KeyActor       = "actor"          // người gọi đã nhận ra, như cột actor của kiểm toán; rỗng khi chưa đăng nhập
	KeyRule        = "rule_id"        // mã luật, từ tệp luật
	KeyVersion     = "version"        // số bản của luật trong tệp của tiến trình này
	KeyEpoch       = "lease_epoch"    // thế hệ của quyền chạy luật
	KeyStored      = "stored_version" // số bản đang đăng ký trong rule_state
	KeyAlertID     = "alert_id"       // mã cảnh báo, 64 ký tự hex; không bao giờ giá trị thực thể
	KeyFrom        = "from"           // đầu một khoảng hở của luật
	KeyTo          = "to"             // cuối (không tính) một khoảng hở của luật
	KeyPanicType   = "panic_type"     // kiểu của giá trị panic; không bao giờ giá trị
	KeyCrashes     = "crashes"        // số lần dừng giữa chừng liên tiếp của một luật hay một việc nền
	KeyJob         = "job"            // tên việc nền trong siem.job_state
	KeyIssue       = "issue"          // khoá của một sự cố, ví dụ archive-late
	KeyUrgent      = "urgent"
	KeySearchID    = "search_id" // mã câu tìm; không bao giờ ghi câu tìm, nó có thể chứa dữ liệu
	KeyState       = "state"     // trạng thái, ví dụ của một câu tìm
	KeyProtocol    = "protocol"  // giao thức của cổng HTTP nhận log: lines, hec, otlp
	KeyDashboard   = "dashboard" // mã trang dashboard, từ tệp trang
	KeyPanel       = "panel"     // số thứ tự ô trong trang, đếm từ 1; không bao giờ câu của ô
	KeyPath        = "path"      // đường dẫn một tệp trên máy, do người vận hành đặt
	KeyGeoIP       = "geoip_db"  // loại tệp GeoIP: city hay asn
	KeyLookup      = "lookup"    // tên bảng tra; không bao giờ khoá hay ô của nó
	KeyFeed        = "feed"      // tên danh sách tải; không bao giờ URL hay khoá của nó
	KeyRelease     = "release"   // bản của kho luật đi kèm
	KeySkipped     = "skipped"   // số mục bị bỏ qua, như luật không dịch được
	KeyDoor        = "door"      // cửa nhận log, cùng giá trị với nhãn door của metric
)

const redacted = "[redacted]"

// New tạo logger JSON ghi ra w, kèm sẵn instance_id ở mọi dòng. Khoá target do app gắn
// bằng With, một lần cho mỗi logger: slog không gộp khoá trùng, gắn hai lần thì dòng JSON
// có hai khoá target. Logger được truyền xuống qua Deps; mã trong internal/ không dùng
// logger toàn cục.
func New(w io.Writer, level slog.Level, instanceID string) *slog.Logger {
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})
	return slog.New(h).With(KeyInstanceID, instanceID)
}

// RawLine là nội dung một bản ghi log, đúng như nguồn gửi.
// Mọi chỗ giữ nội dung log của khách dùng kiểu này thay vì []byte, để một lệnh log
// hay fmt vô tình đưa cả bản ghi vào cũng không làm rò dữ liệu (T-17).
// Cần byte thật thì chuyển kiểu tường minh: []byte(r).
type RawLine []byte

// LogValue trả độ dài thay cho nội dung, đủ để chẩn đoán "bản ghi quá dài".
func (r RawLine) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Int(KeyLen, len(r)),
		slog.String(KeyContent, redacted),
	)
}

// String che nội dung khi RawLine bị in bằng fmt (%v, %s, %q, %x).
func (RawLine) String() string { return redacted }

// GoString che nội dung khi in bằng %#v.
func (RawLine) GoString() string { return redacted }

// MarshalJSON che nội dung khi RawLine nằm trong một struct đi qua encoding/json
// (slog.Any của struct không gọi LogValue của trường con).
func (r RawLine) MarshalJSON() ([]byte, error) {
	return []byte(`{"` + KeyLen + `":` + strconv.Itoa(len(r)) + `,"` + KeyContent + `":"` + redacted + `"}`), nil
}

// Secret là một giá trị bí mật (token, mật khẩu, DSN) đọc từ cấu hình.
// String, GoString và LogValue đều che, để cả fmt lẫn slog không in ra.
type Secret string

// String che giá trị khi Secret bị in bằng fmt.
func (Secret) String() string { return redacted }

// GoString che giá trị khi in bằng %#v.
func (Secret) GoString() string { return redacted }

// MarshalJSON che giá trị khi Secret nằm trong một struct đi qua encoding/json.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// LogValue che giá trị khi Secret đi vào slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// Reveal trả giá trị thật. Chỉ gọi ở đúng chỗ cần dùng bí mật (mở kết nối, dựng header),
// không truyền kết quả đi xa hơn.
func (s Secret) Reveal() string { return string(s) }
