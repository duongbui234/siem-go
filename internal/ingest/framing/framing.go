// Package framing tách luồng byte syslog thành từng bản ghi theo hai kiểu khung:
// octet-counting (RFC 5425, RFC 6587 mục 3.4.1) và LF (RFC 6587 mục 3.4.2).
//
// Gói không biết gì về mạng hay nguồn: nhận một io.Reader, trả từng khung. Nhờ vậy tách
// khung test được bằng hàm thuần, có benchmark và fuzz, không cần socket.
package framing

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

const (
	// MaxRecordBytes là trần của một bản ghi, chung cho mọi cửa (LLD 03 mục 3.9): phần dài hơn bị
	// bỏ và bản ghi mang cờ truncated. Hằng nằm ở gói thấp nhất để cửa syslog và cửa HTTP không thể
	// lệch nhau.
	MaxRecordBytes = 256 << 10
	// keptBuffer là sức chứa lớn nhất Reader giữ lại giữa hai khung. Một dòng dài làm bộ đệm lớn tới
	// MaxRecordBytes; giữ nó thì mỗi kết nối từng gửi một dòng dài chiếm 256 KiB cho tới khi đóng.
	keptBuffer = 64 << 10
	// HardLimitBytes là độ dài khung lớn nhất được chấp nhận dù có cắt, 1 MiB.
	// Khung khai báo dài hơn là dấu hiệu tấn công hoặc lệch khung: đóng kết nối thay vì
	// đọc bỏ hàng trăm MiB.
	HardLimitBytes = 1 << 20
	// maxLenDigits là số chữ số tối đa của MSG-LEN: 1 MiB có 7 chữ số; chữ số thứ 8 chắc
	// chắn vượt HardLimitBytes nên dừng đọc sớm, không tích luỹ số quá lớn.
	maxLenDigits = 7
)

var (
	// ErrFraming báo luồng không theo đúng khung (MSG-LEN không theo sau bởi dấu cách,
	// MSG-LEN bằng 0). Sau lỗi này không còn biết bản ghi kế tiếp bắt đầu ở đâu: người gọi
	// phải đóng kết nối.
	ErrFraming = errors.New("framing error")
	// ErrFrameTooLarge báo khung dài hơn HardLimitBytes; người gọi phải đóng kết nối.
	ErrFrameTooLarge = errors.New("frame exceeds hard limit")
)

// Frame là một bản ghi đã tách.
type Frame struct {
	// Data là nội dung bản ghi, không gồm MSG-LEN hay ký tự LF kết thúc. Chỉ hợp lệ tới lần
	// gọi Next kế tiếp: Reader dùng lại bộ đệm để đường nóng không cấp phát mỗi bản ghi.
	// Kiểu RawLine để một lệnh log hay fmt nhận cả Frame cũng không in ra nội dung (T-17).
	Data logging.RawLine
	// Truncated là true khi bản ghi dài hơn giới hạn và Data chỉ giữ phần đầu.
	Truncated bool
	// OriginalSize là độ dài bản ghi trước khi cắt, tính bằng byte.
	OriginalSize int
}

// Reader đọc lần lượt từng khung từ một kết nối.
type Reader struct {
	br  *bufio.Reader
	max int
	buf []byte
}

// NewReader tạo Reader đọc từ r. maxRecordBytes là giới hạn của một bản ghi; ≤ 0 nghĩa là
// MaxRecordBytes, lớn hơn HardLimitBytes thì bị hạ. Một Reader chỉ dùng từ một goroutine.
func NewReader(r io.Reader, maxRecordBytes int) *Reader {
	if maxRecordBytes <= 0 {
		maxRecordBytes = MaxRecordBytes
	}
	maxRecordBytes = min(maxRecordBytes, HardLimitBytes)
	return &Reader{br: bufio.NewReaderSize(r, 64<<10), max: maxRecordBytes}
}

// Next trả khung kế tiếp. Kiểu khung chọn theo byte đầu của từng khung như rsyslog:
// chữ số 1–9 là octet-counting, còn lại là LF (bản ghi syslog luôn bắt đầu bằng "<", nên
// không nhầm). Dòng rỗng giữa các bản ghi LF bị bỏ qua.
//
// Lỗi: io.EOF khi luồng kết thúc đúng ranh giới khung; io.ErrUnexpectedEOF khi luồng đứt
// giữa một khung octet-counting; ErrFraming, ErrFrameTooLarge như mô tả ở trên; lỗi đọc
// của r được trả nguyên (bọc).
func (r *Reader) Next() (Frame, error) {
	// Data của khung trước hết hạn ở lời gọi này, nên bộ đệm lớn được nhả TRƯỚC khi chặn chờ byte
	// mới: kết nối rảnh không giữ nó. Cái giá là một lần cấp phát cho mỗi dòng dài hơn keptBuffer,
	// thứ hiếm trong log thật.
	if cap(r.buf) > keptBuffer {
		r.buf = nil
	}
	for {
		b, err := r.br.Peek(1)
		if err != nil {
			return Frame{}, err // io.EOF ở ranh giới khung, hoặc lỗi đọc
		}
		switch {
		case b[0] >= '1' && b[0] <= '9':
			return r.octetCounted()
		case b[0] == '\n':
			_, _ = r.br.ReadByte() // dòng rỗng: Peek vừa thấy byte này nên ReadByte không lỗi
			continue
		default:
			return r.lineFramed()
		}
	}
}

// octetCounted đọc "MSG-LEN SP SYSLOG-MSG".
func (r *Reader) octetCounted() (Frame, error) {
	n := 0
	for digits := 0; ; digits++ {
		c, err := r.br.ReadByte()
		if err != nil {
			return Frame{}, unexpected(err)
		}
		if c == ' ' {
			break
		}
		if c < '0' || c > '9' {
			return Frame{}, fmt.Errorf("%w: invalid byte 0x%02x in MSG-LEN", ErrFraming, c)
		}
		if digits == maxLenDigits {
			return Frame{}, fmt.Errorf("%w: MSG-LEN has more than %d digits", ErrFrameTooLarge, maxLenDigits)
		}
		n = n*10 + int(c-'0')
	}
	if n > HardLimitBytes {
		return Frame{}, fmt.Errorf("%w: MSG-LEN %d", ErrFrameTooLarge, n)
	}
	keep := min(n, r.max)
	r.buf = grow(r.buf, keep)
	if _, err := io.ReadFull(r.br, r.buf); err != nil {
		return Frame{}, unexpected(err)
	}
	// Phần vượt giới hạn bị đọc bỏ chứ không giữ: bản ghi vẫn được nhận,
	// và đọc bỏ giữ đúng ranh giới cho khung sau.
	if _, err := r.br.Discard(n - keep); err != nil {
		return Frame{}, unexpected(err)
	}
	return Frame{Data: r.buf, Truncated: n > keep, OriginalSize: n}, nil
}

// lineFramed đọc tới LF. Bản ghi cuối không có LF trước EOF vẫn được trả: nhiều nguồn
// (logger, nc) đóng kết nối ngay sau bản ghi cuối mà không gửi LF.
func (r *Reader) lineFramed() (Frame, error) {
	r.buf = r.buf[:0]
	size := 0
	for {
		chunk, err := r.br.ReadSlice('\n')
		line := bytes.TrimSuffix(chunk, []byte{'\n'})
		size += len(line)
		if size > HardLimitBytes {
			return Frame{}, fmt.Errorf("%w: line longer than %d bytes", ErrFrameTooLarge, HardLimitBytes)
		}
		if room := r.max - len(r.buf); room > 0 {
			r.buf = append(r.buf, line[:min(room, len(line))]...)
		}
		switch {
		case err == nil:
			return Frame{Data: r.buf, Truncated: size > len(r.buf), OriginalSize: size}, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue // dòng dài hơn bộ đệm bufio: đọc tiếp phần sau
		case errors.Is(err, io.EOF) && size > 0:
			return Frame{Data: r.buf, Truncated: size > len(r.buf), OriginalSize: size}, nil
		default:
			return Frame{}, err
		}
	}
}

// unexpected đổi EOF giữa khung thành io.ErrUnexpectedEOF: luồng đứt khi bản ghi chưa đủ.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

// grow trả b có độ dài n, dùng lại mảng cũ khi đủ sức chứa.
func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n)
	}
	return b[:n]
}
