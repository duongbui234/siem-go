// Package ids tính các định danh tất định của siem-go: mã sự kiện, mã tín hiệu, mã cảnh báo và
// token khử trùng của khối ghi (ADR-0024, ADR-0036; công thức và giá trị mẫu ở LLD 02 mục 3.1).
//
// Tất định nghĩa là cùng đầu vào luôn ra cùng định danh: bản phát lại sau khi một dịch vụ sập sinh
// lại đúng định danh cũ, nên phép đếm theo định danh khác nhau vẫn đúng. Kho sự kiện không tự bỏ
// dòng trùng.
//
// Cách ghép: chuỗi đem băm gồm nhiều phần, mỗi phần là 4 byte độ dài (big-endian) rồi chính nó, nên
// không giá trị nào giả được ranh giới giữa hai phần (T-27). Chữ là UTF-8 nguyên văn; số là 8 byte
// big-endian, thời điểm là số mili giây epoch; UUID và băm là byte thô. Phần đầu là tên công thức
// kèm phiên bản; riêng mã sự kiện có thêm phần thứ hai là loại. Định danh là SHA-256 của chuỗi đó,
// lấy 16 byte đầu, hoặc đủ 32 byte với mã cảnh báo và token.
//
// Đổi công thức là đổi hợp đồng: cần ADR và tăng phiên bản trong tên công thức. Giá trị mẫu ở
// testdata/ids.json phải đỏ trước khi được sửa.
package ids

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Tên công thức, là phần đầu tiên của chuỗi đem băm. Đuôi là phiên bản: đổi công thức nào thì tăng
// đúng đuôi đó.
const (
	eventScheme  = "siem-v2"
	signalScheme = "signal-v1"
	alertScheme  = "alert-v1"
	blockScheme  = "block-v2"
)

// idBufSize là cỡ mảng trên stack để ghép chuỗi: đủ cho mã nguồn và mã lô thường gặp. Dài hơn thì
// append tự cấp phát, kết quả không đổi.
const idBufSize = 256

// EventID là mã sự kiện, 16 byte: FixedString(16) ở ClickHouse, bytes trong protobuf.
type EventID [16]byte

// String trả hex chữ thường 32 ký tự, dạng hiển thị ở API và log.
func (id EventID) String() string { return hex.EncodeToString(id[:]) }

// SignalID là mã tín hiệu (một lần luật khớp), 16 byte.
type SignalID [16]byte

// String trả hex chữ thường 32 ký tự.
func (id SignalID) String() string { return hex.EncodeToString(id[:]) }

// AlertID là mã cảnh báo, đủ 32 byte (ADR-0036 mục 6): String ra 64 ký tự hex như ràng buộc
// PostgreSQL và API đang có.
type AlertID [32]byte

// String trả hex chữ thường 64 ký tự.
func (id AlertID) String() string { return hex.EncodeToString(id[:]) }

// EntityField là một trường thực thể của luật, ví dụ {src_endpoint.ip, 203.0.113.9}; luật khai một
// hoặc hai trường (ADR-0034). Value đến từ log nên chứa được mọi ký tự.
type EntityField struct{ Name, Value string }

// EntityHash là SHA-256 của thực thể, các cặp (tên, giá trị) xếp theo tên và ghép theo độ dài, nên {"ab",""} khác
// {"a","b"}. Bảng cảnh báo lập chỉ mục trên nó thay vì trên giá trị: một dòng lệnh 32 KB vẫn tra được (ca nano số 15).
// Thứ tự của entity không quan trọng, và slice của người gọi không bị đổi.
func EntityHash(entity []EntityField) [32]byte {
	var buf [idBufSize]byte
	return sha256.Sum256(appendEntity(buf[:0], entity))
}

// HTTPEventID là mã của dòng thứ line (đếm từ 0) trong lô batchID mà nguồn sourceID gửi qua HTTP;
// HEC và OTLP dùng cùng công thức, mỗi sự kiện của lô là một dòng. content được băm riêng trước khi
// ghép: gửi lại cùng mã lô với nội dung khác ra mã khác, nên kẻ có token không đè được sự kiện cũ
// trong phép đếm (T-32). install và sourceID lấy từ cấu hình và danh tính kết nối, không từ log.
func HTTPEventID(install uuid.UUID, sourceID, batchID string, line uint64, content []byte) EventID {
	var buf [idBufSize]byte
	b := appendHead(buf[:0], eventScheme, "http", install)
	b = appendPart(b, sourceID)
	b = appendPart(b, batchID)
	b = appendNumber(b, line)
	sum := sha256.Sum256(content)
	return eventID(appendPart(b, sum[:]))
}

// SyslogEventID là mã của bản ghi thứ record (đếm từ 0) trên kết nối connID của nguồn sourceID, cho
// mọi kênh syslog. Syslog không có mã lô: gửi lại qua kết nối mới là sự kiện mới, còn producer thử
// lại trên cùng kết nối ra đúng mã cũ. Không băm nội dung vì connID do máy chủ sinh, người gửi
// không chọn được.
func SyslogEventID(install uuid.UUID, sourceID, connID string, record uint64) EventID {
	var buf [idBufSize]byte
	b := appendHead(buf[:0], eventScheme, "syslog", install)
	b = appendPart(b, sourceID)
	b = appendPart(b, connID)
	return eventID(appendNumber(b, record))
}

// ConnectorEventID là mã của bản ghi mà connector kéo về. recordID là mã sự kiện do hãng đặt (hãng
// không đặt thì tên đầy đủ của đối tượng cộng số thứ tự bản ghi), content là JSON đã sắp khoá và bỏ
// phần vỏ đổi theo mỗi lần tải (ADR-0036 mục 1). Đọc gối lại một trang ra đúng mã cũ, nên connector
// được đọc lại cho chắc mà không đếm hai lần (INV-11).
func ConnectorEventID(install uuid.UUID, sourceID, recordID string, content []byte) EventID {
	var buf [idBufSize]byte
	b := appendHead(buf[:0], eventScheme, "connector", install)
	b = appendPart(b, sourceID)
	b = appendPart(b, recordID)
	sum := sha256.Sum256(content)
	return eventID(appendPart(b, sum[:]))
}

// SplitEventID là mã của sự kiện thứ index mà parser tách ra từ một dòng có mã parent (ADR-0032).
// Không cần install: parent đã mang nó.
func SplitEventID(parent EventID, index uint64) EventID {
	var buf [idBufSize]byte
	b := appendPart(buf[:0], eventScheme)
	b = appendPart(b, "split")
	b = appendPart(b, parent[:])
	return eventID(appendNumber(b, index))
}

// AuditEventID là mã sự kiện của dòng số seq trong bảng kiểm toán, hash là băm của chính dòng đó trong chuỗi (cột
// siem.audit_log.hash). Chép lại cùng một dòng sau khi việc xuất chết thì ra đúng mã cũ (INV-11). Hai nội dung khác nhau
// mang cùng số, vì database được khôi phục hay vì có người viết lại đuôi bảng, thì ra hai mã, nên đường tìm bỏ trùng
// theo mã không để bản này che bản kia (ADR-0049, T-07).
func AuditEventID(install uuid.UUID, seq uint64, hash [sha256.Size]byte) EventID {
	var buf [idBufSize]byte
	b := appendNumber(appendHead(buf[:0], eventScheme, "audit", install), seq)
	return eventID(appendPart(b, hash[:]))
}

// InstantSignalID là mã tín hiệu của luật tức thời: luật ruleID khớp sự kiện event. Chạy lại cùng
// sự kiện qua cùng luật, kể cả sau khi sửa luật, ra đúng mã cũ.
func InstantSignalID(install uuid.UUID, ruleID string, event EventID) SignalID {
	var buf [idBufSize]byte
	b := appendRule(buf[:0], signalScheme, install, ruleID)
	return signalID(appendPart(b, event[:]))
}

// ScheduledSignalID là mã tín hiệu của luật theo lịch cho một thực thể trong cửa sổ bắt đầu lúc
// windowStart. Cửa sổ đang mở được tính nhiều lần: số đếm lớn dần còn mã giữ nguyên. Thứ tự của
// entity không quan trọng, và slice của người gọi không bị đổi.
func ScheduledSignalID(install uuid.UUID, ruleID string, entity []EntityField, windowStart time.Time) SignalID {
	var buf [idBufSize]byte
	b := appendRule(buf[:0], signalScheme, install, ruleID)
	return signalID(appendTime(appendEntity(b, entity), windowStart))
}

// NewAlertID là khoá cảnh báo. start là đầu cửa sổ với luật theo lịch, đầu khoảng gộp với luật tức
// thời; luật tức thời gặp thực thể rỗng thì truyền một trường tên event_id, giá trị là mã sự kiện
// dạng hex. Phiên bản luật không nằm trong khoá: sửa luật rồi tính lại cửa sổ cũ thì cập nhật cảnh
// báo cũ (INV-05). Thứ tự của entity không quan trọng, và slice của người gọi không bị đổi.
func NewAlertID(install uuid.UUID, ruleID string, entity []EntityField, start time.Time) AlertID {
	var buf [idBufSize]byte
	b := appendRule(buf[:0], alertScheme, install, ruleID)
	return sha256.Sum256(appendTime(appendEntity(b, entity), start))
}

// BlockToken là insert_deduplication_token của một khối ghi kho: dải [first, last] của partition
// trong topic có mã topicID, shard đích và số lần đọc bù (0 ở đường thường). Dùng mã topic chứ
// không dùng tên, vì topic xoá rồi tạo lại đếm offset lại từ 0 và token cũ sẽ làm ClickHouse bỏ dữ
// liệu mới. Số lần đọc bù đổi token, để ghi lại được khối mà Keeper đã nhớ nhưng bản sao đang thiếu
// (ADR-0024). Trả 64 ký tự hex.
func BlockToken(topicID [16]byte, partition int32, first, last int64, shard, refill uint32) string {
	var buf [idBufSize]byte
	b := appendPart(buf[:0], blockScheme)
	b = appendPart(b, topicID[:])
	b = appendNumber(b, uint64(partition)) //nolint:gosec // G115: giữ nguyên bit, partition và offset của Kafka không âm
	b = appendNumber(b, uint64(first))     //nolint:gosec // G115: như trên
	b = appendNumber(b, uint64(last))      //nolint:gosec // G115: như trên
	b = appendNumber(b, uint64(shard))
	sum := sha256.Sum256(appendNumber(b, uint64(refill)))
	return hex.EncodeToString(sum[:])
}

// appendRule nối ba phần mở đầu chung của mã tín hiệu và mã cảnh báo.
func appendRule(b []byte, scheme string, install uuid.UUID, ruleID string) []byte {
	b = appendPart(b, scheme)
	b = appendPart(b, install[:])
	return appendPart(b, ruleID)
}

// appendEntity nối từng cặp (tên, giá trị), xếp theo tên. Chép ra mảng riêng rồi mới xếp: xếp tại
// chỗ sẽ đảo thứ tự slice của người gọi. Trùng tên thì xếp tiếp theo giá trị, để kết quả không phụ
// thuộc thứ tự đưa vào trong mọi trường hợp.
func appendEntity(b []byte, entity []EntityField) []byte {
	var arr [2]EntityField // ADR-0034: một hoặc hai trường
	sorted := append(arr[:0], entity...)
	slices.SortFunc(sorted, func(a, z EntityField) int {
		return cmp.Or(strings.Compare(a.Name, z.Name), strings.Compare(a.Value, z.Value))
	})
	for _, f := range sorted {
		b = appendPart(appendPart(b, f.Name), f.Value)
	}
	return b
}

// appendTime nối thời điểm t dạng mili giây epoch: không phụ thuộc múi giờ, và bỏ phần dưới mili
// giây vì kho chỉ giữ tới mili giây.
func appendTime(b []byte, t time.Time) []byte {
	return appendNumber(b, uint64(t.UnixMilli())) //nolint:gosec // G115: giữ nguyên bit, thời điểm trước 1970 vẫn ra byte riêng
}

// appendHead nối ba phần mở đầu chung: tên công thức, loại và mã bản cài. Loại đứng ngay sau tên để
// hai loại có cùng các phần còn lại không bao giờ ra cùng mã.
func appendHead(b []byte, scheme, kind string, install uuid.UUID) []byte {
	b = appendPart(b, scheme)
	b = appendPart(b, kind)
	return appendPart(b, install[:])
}

// appendPart nối một phần vào b: 4 byte độ dài (big-endian) rồi chính nó. Mọi định danh dựng chuỗi
// đem băm bằng hàm này, nên ("a|b","c") và ("a","b|c") không bao giờ ra cùng byte (T-27). Nhận cả
// string lẫn []byte để người gọi không phải chép chuỗi sang slice. Trả b đã dài thêm, như append.
func appendPart[P string | []byte](b []byte, part P) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(part))) //nolint:gosec // G115: mọi phần đến từ một bản ghi tối đa 1 MiB
	return append(b, part...)
}

// appendNumber nối n thành một phần dài 8 byte big-endian. Số dòng, số bản ghi và số thứ tự dùng
// chung dạng này, nên số 1 và chữ "1" là hai chuỗi byte khác nhau.
func appendNumber(b []byte, n uint64) []byte {
	b = binary.BigEndian.AppendUint32(b, 8)
	return binary.BigEndian.AppendUint64(b, n)
}

// signalID băm chuỗi đã ghép và lấy 16 byte đầu, cùng độ dài với mã sự kiện vì tín hiệu được ghi
// vào kho sự kiện.
func signalID(b []byte) SignalID {
	sum := sha256.Sum256(b)
	return SignalID(sum[:16])
}

// eventID băm chuỗi đã ghép và lấy 16 byte đầu: 128 bit đủ để hai sự kiện khác nhau không trùng mã,
// còn cột này không nén được trong kho nên ngắn hơn là rẻ hơn.
func eventID(b []byte) EventID {
	sum := sha256.Sum256(b)
	return EventID(sum[:16])
}
