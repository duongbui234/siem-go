// Package proxyproto đọc header PROXY protocol v2 mà máy cân bằng tải đặt trước byte đầu của mỗi kết nối TCP, để cửa
// nhận thấy địa chỉ thật của người gửi (T-30, LLD 15c mục 3.3).
//
// HAProxy ở tầng 4 mở một kết nối mới tới ingest, nên ingest chỉ thấy địa chỉ của HAProxy. Header là lời HAProxy nói
// "kết nối này của ai", và ai cũng viết được nó. Vì vậy gói chỉ nghe lời đó từ địa chỉ đã khai; nơi khác mà gửi header
// thì bị đóng. Gói không biết gì về nguồn, TLS hay syslog.
//
// Chỉ đọc bản 2 (dạng nhị phân) và chỉ TCP. TLV bị đọc rồi bỏ.
package proxyproto

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
)

// Lý do đóng một kết nối vì header, cũng là nhãn reason của số đo bên gọi.
const (
	// ReasonStranger: địa chỉ chưa khai mà gửi header. Có người giả làm máy cân bằng tải, hay quên khai nó.
	ReasonStranger = "stranger"
	// ReasonMalformed: máy đã khai gửi thứ không phải header v2, hay đứt giữa header.
	ReasonMalformed = "malformed"
	// ReasonFamily: header nói về một kết nối không phải TCP qua IPv4 hay IPv6.
	ReasonFamily = "family"
	// ReasonTooLong: header khai dài hơn maxHeaderBytes.
	ReasonTooLong = "too_long"
	// ReasonTimeout: máy đã khai không gửi đủ header trong hạn.
	ReasonTimeout = "timeout"
)

// signature là 12 byte mở đầu của bản 2. Không giao thức nào siem-go nhận bắt đầu như vậy: TLS bắt đầu bằng 0x16, syslog
// bằng "<" hay một chữ số.
const signature = "\r\n\r\n\x00\r\nQUIT\n"

const (
	// fixedBytes là phần luôn có: chữ ký, phiên bản và lệnh, họ địa chỉ, độ dài phần sau.
	fixedBytes = len(signature) + 4
	// maxHeaderBytes là trần của cả header. Hai địa chỉ IPv6 mới tới 52 byte, còn lại là chỗ cho TLV; đặc tả cho tới
	// 65.551 byte, quá mức cần để đọc rồi bỏ.
	maxHeaderBytes = 4096

	commandLocal = 0x20 // bản 2, lệnh LOCAL: kết nối của chính proxy, như lần nó hỏi thăm sức khoẻ
	commandProxy = 0x21 // bản 2, lệnh PROXY: kết nối thay cho người khác

	familyTCP4 = 0x11
	familyTCP6 = 0x21
	blockTCP4  = 4 + 4 + 2 + 2   // địa chỉ gửi, địa chỉ nhận, cổng gửi, cổng nhận
	blockTCP6  = 16 + 16 + 2 + 2 // như trên
)

// headerError là một header không nhận được. Thông điệp chỉ nói dạng sai, không bao giờ chép byte đã đọc: chúng có thể là
// nội dung log của một người gửi không qua proxy (T-17).
type headerError struct {
	reason string // một hằng Reason…
	detail string
}

// Error thoả interface error.
func (e *headerError) Error() string { return "proxy protocol header: " + e.detail }

// malformed tạo lỗi cho một header sai dạng.
func malformed(detail string) error { return &headerError{ReasonMalformed, detail} }

// reasonOf xếp lỗi của readHeader vào một nhãn. Lỗi mạng không phải hết hạn nghĩa là bên kia bỏ đi khi chưa gửi xong, nên
// nó là malformed.
func reasonOf(err error) string {
	if e, ok := errors.AsType[*headerError](err); ok {
		return e.reason
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return ReasonTimeout
	}
	return ReasonMalformed
}

// readHeader đọc một header v2 từ r và trả địa chỉ gửi mà nó khai. local = true nghĩa là kết nối của chính proxy: addr
// rỗng, người gọi giữ địa chỉ thật.
//
// Thành công thì đã đọc đúng 16 + độ dài khai báo, không thừa byte nào: byte kế tiếp là của TLS hay syslog. Lỗi thì đã
// đọc nhiều nhất maxHeaderBytes, và luồng không dùng tiếp được. Hàm không giữ trạng thái và không biết gì về kết nối, để
// fuzz chạy thẳng vào nó; nó chặn theo r, nên hạn đọc là việc của người gọi.
func readHeader(r io.Reader) (addr netip.AddrPort, local bool, err error) {
	var head [fixedBytes]byte
	_, same, err := readSignature(r, head[:len(signature)], 0)
	if err != nil {
		return netip.AddrPort{}, false, err
	}
	if !same {
		return netip.AddrPort{}, false, malformed("no version 2 signature")
	}
	if _, err := io.ReadFull(r, head[len(signature):]); err != nil {
		return netip.AddrPort{}, false, err // giữ lỗi gốc: reasonOf phân loại theo nó
	}
	command, family, size := head[12], head[13], int(binary.BigEndian.Uint16(head[14:]))
	if command != commandProxy && command != commandLocal {
		return netip.AddrPort{}, false, malformed("unknown version or command")
	}
	if fixedBytes+size > maxHeaderBytes {
		return netip.AddrPort{}, false, &headerError{ReasonTooLong, "longer than 4096 bytes"}
	}
	need := 0 // LOCAL: họ địa chỉ và khối địa chỉ không có nghĩa, đọc qua rồi bỏ
	if command == commandProxy {
		switch family {
		case familyTCP4:
			need = blockTCP4
		case familyTCP6:
			need = blockTCP6
		default:
			// Đặc tả cho phép nhận rồi dùng địa chỉ thật. Ở cửa TCP địa chỉ là danh tính, nên không đoán.
			return netip.AddrPort{}, false, &headerError{ReasonFamily, "not a tcp connection over ipv4 or ipv6"}
		}
	}
	if size < need {
		return netip.AddrPort{}, false, malformed("address block too short")
	}
	rest := make([]byte, size) // size đã có trần ở trên
	if _, err := io.ReadFull(r, rest); err != nil {
		return netip.AddrPort{}, false, err
	}
	switch need {
	case blockTCP4:
		ip := netip.AddrFrom4([4]byte(rest[:4]))
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[8:])), false, nil
	case blockTCP6:
		// Unmap: HAProxy nghe ở cổng IPv6 thì người gửi IPv4 hiện ra dạng ::ffff:192.0.2.7, mà dải đã khai là IPv4.
		ip := netip.AddrFrom16([16]byte(rest[:16])).Unmap()
		return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(rest[32:])), false, nil
	default:
		return netip.AddrPort{}, true, nil
	}
}

// readSignature đọc tiếp vào buf (dài đúng bằng chữ ký) cho tới khi đủ chữ ký hay gặp byte đầu tiên khác nó. have là số
// byte đã có trong buf từ lần trước và đã biết là giống; lần đầu là 0. So dần chứ không chờ đủ 12 byte: một dòng syslog
// ngắn hơn 12 byte mà phải chờ thì không được xử lý tới khi có dòng kế.
//
// n là số byte đã nằm trong buf; same = true khi đủ 12 byte giống hệt. Lỗi đọc chỉ được trả khi những gì đã đọc vẫn còn
// giống chữ ký.
func readSignature(r io.Reader, buf []byte, have int) (n int, same bool, err error) {
	for n = have; n < len(buf); {
		m, err := r.Read(buf[n:])
		n += m
		if string(buf[:n]) != signature[:n] {
			return n, false, nil // lỗi đi cùng byte, nếu có, sẽ hiện lại ở lần đọc sau
		}
		if err != nil && n < len(buf) {
			return n, false, err
		}
	}
	return n, true, nil
}
