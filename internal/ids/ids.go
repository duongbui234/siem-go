// Package ids tính các định danh tất định của siem-go: mã sự kiện, mã tín hiệu, mã cảnh báo
// (ADR-0024, ADR-0036; công thức và giá trị mẫu ở LLD 02 mục 3.1).
//
// Tất định nghĩa là cùng đầu vào luôn ra cùng định danh: bản phát lại sau khi một dịch vụ sập sinh
// lại đúng định danh cũ, nên phép đếm theo định danh khác nhau vẫn đúng. Kho sự kiện không tự bỏ
// dòng trùng.
//
// Cách ghép: chuỗi đem băm gồm nhiều phần, mỗi phần là 4 byte độ dài (big-endian) rồi chính nó, nên
// không giá trị nào giả được ranh giới giữa hai phần (T-27). Chữ là UTF-8 nguyên văn; số là 8 byte
// big-endian; UUID và băm là byte thô. Phần đầu là tên công thức kèm phiên bản, phần hai là loại.
// Định danh là các byte đầu của SHA-256 của chuỗi đó.
//
// Đổi công thức là đổi hợp đồng: cần ADR và tăng phiên bản trong tên công thức. Giá trị mẫu ở
// testdata/ids.json phải đỏ trước khi được sửa.
//
// Công thức cũ (tiền tố "siem-v1", có tenant) nằm ở legacy.go cho tới khi người gọi chuyển hết.
package ids

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"

	"github.com/google/uuid"
)

// eventScheme là tên công thức của mã sự kiện, phần đầu tiên của chuỗi đem băm.
const eventScheme = "siem-v2"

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

// AuditEventID là mã sự kiện của dòng số seq trong bảng kiểm toán (ADR-0020), để ghi lại dòng đó
// sau khi tiến trình ghi chết không thành hai sự kiện.
func AuditEventID(install uuid.UUID, seq uint64) EventID {
	var buf [idBufSize]byte
	return eventID(appendNumber(appendHead(buf[:0], eventScheme, "audit", install), seq))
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

// eventID băm chuỗi đã ghép và lấy 16 byte đầu: 128 bit đủ để hai sự kiện khác nhau không trùng mã,
// còn cột này không nén được trong kho nên ngắn hơn là rẻ hơn.
func eventID(b []byte) EventID {
	sum := sha256.Sum256(b)
	return EventID(sum[:16])
}
