// Package identity là tất cả những gì cửa nhận biết về người gửi (ADR-0023, LLD 03 mục 3.4): loại
// danh tính, câu trả lời về một danh tính, và interface Directory mà app cài trên bản chụp nguồn.
//
// Gói không đọc tệp hay database nào, và cửa nhận không import source hay snapshot (F-20): PostgreSQL
// chết thì cửa nhận không biết, nó chỉ hỏi Directory.
package identity

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net/netip"
)

// Kind là loại danh tính được hỏi. Zero value không phải loại nào, nên quên gán thì không khớp danh
// tính nào trong bảng.
type Kind uint8

const (
	// KindToken là token mang trong header Authorization của cửa HTTP.
	KindToken Kind = iota + 1
	// KindCert là chứng chỉ client của cửa syslog TLS.
	KindCert
)

// Channel là cổng syslog không mã hoá mà một địa chỉ được khai cho: ở đó không có token hay chứng chỉ, danh tính là
// cặp (cổng, địa chỉ gửi), một danh tính YẾU (ADR-0023). Giá trị zero không phải cổng nào, nên quên gán thì không khớp
// dải nào.
type Channel uint8

const (
	// ChannelSyslogTCP là cổng syslog TCP thường.
	ChannelSyslogTCP Channel = iota + 1
	// ChannelSyslogUDP là cổng syslog UDP.
	ChannelSyslogUDP
)

// String trả tên cổng như trong bảng địa chỉ và nhãn door của số đo. Giá trị lạ là "unknown".
func (c Channel) String() string {
	switch c {
	case ChannelSyslogTCP:
		return "syslog_tcp"
	case ChannelSyslogUDP:
		return "syslog_udp"
	default:
		return "unknown"
	}
}

// Verdict là câu trả lời về một danh tính. Người gọi chỉ nhận khi là Known; Unsure nghĩa là "chưa
// biết, thử lại" (HTTP 503), còn lại là từ chối (HTTP 401). Giá trị zero là Unsure: quên gán thì thành
// "không biết", không thành "cho qua".
type Verdict uint8

const (
	// Unsure là chưa có bảng nguồn, hay danh tính không có trong một bản quá cũ để kết luận.
	Unsure Verdict = iota
	// Known là danh tính đúng loại, chưa thu hồi.
	Known
	// Unknown là không có trong bản chụp còn mới.
	Unknown
	// Revoked là đã thu hồi, hay danh tính của loại cửa khác.
	Revoked
	// Blocked là nằm trong tệp chặn khẩn của máy này.
	Blocked
)

// String trả tên dùng làm nhãn reason của siem_ingest_auth_rejected_total và trong log. Giá trị lạ
// cũng là "unsure", cùng tinh thần với zero value.
func (v Verdict) String() string {
	switch v {
	case Known:
		return "known"
	case Unknown:
		return "unknown"
	case Revoked:
		return "revoked"
	case Blocked:
		return "blocked"
	case Unsure:
		return "unsure"
	default:
		return "unsure"
	}
}

// Directory là thứ duy nhất cửa nhận biết về nguồn. Lookup trả lời danh tính loại k có mã băm sum;
// LookupAddr trả lời địa chỉ gửi addr trên cổng c, lấy dải hẹp nhất đã khai chứa nó (bỏ dạng
// IPv4-mapped), và chỉ trả Known, Unknown hay Unsure. sourceID chỉ có nghĩa khi v là Known. Cả hai
// không được chặn và phải dùng được từ nhiều goroutine: cửa syslog gọi chúng ở mỗi bản ghi.
type Directory interface {
	Lookup(k Kind, sum [32]byte) (sourceID string, v Verdict)
	LookupAddr(c Channel, addr netip.Addr) (sourceID string, v Verdict)
	// Loaded báo đã có một bảng nguồn nào chưa, dù cũ tới đâu. /health của cửa HTTP hỏi nó: chưa có bảng thì mọi
	// token là Unsure nên chưa nên gửi tới đây, còn bảng cũ vì PostgreSQL chết thì vẫn nhận nguồn đã biết (INV-15).
	Loaded() bool
}

// TokenPrefix mở đầu mọi token siemctl sinh ra. Cửa HTTP từ chối header không có nó trước khi tra.
const TokenPrefix = "sgo_"

// TokenSum trả SHA-256 của token, cả chuỗi kể cả "sgo_": đúng giá trị siemctl lưu khi tạo token
// (source.Sum). Cửa HTTP tra bằng mã này nên token dạng rõ không đi xa hơn header của yêu cầu.
func TokenSum(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// ErrUnverified báo kết nối TLS chưa có chứng chỉ client đã được xác minh theo CA.
var ErrUnverified = errors.New("peer certificate not verified")

// CertSum trả SHA-256 của chứng chỉ client (DER) của kết nối đã bắt tay xong.
//
// Chỉ kết nối đã xác minh chuỗi chứng chỉ theo CA (cs.VerifiedChains khác rỗng) mới có mã: cấu hình
// TLS lỡ tay không đòi chứng chỉ client thì hàm từ chối (ErrUnverified) chứ không tin chứng chỉ chưa
// kiểm. Danh tính chỉ đến từ mã băm của cả chứng chỉ, không từ subject hay SAN, càng không từ nội
// dung log (INV-03, T-01).
func CertSum(cs tls.ConnectionState) ([32]byte, error) {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return [32]byte{}, ErrUnverified
	}
	return sha256.Sum256(cs.PeerCertificates[0].Raw), nil
}
