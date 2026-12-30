// Package syslog tách header syslog RFC 5424 và RFC 3164 khỏi phần thông điệp, để parser
// theo ứng dụng (sshd) chỉ phải đọc MSG (TD-09).
//
// Gói không cấp phát chuỗi cho MSG: Msg trỏ vào byte của bản ghi gốc, đường nóng của
// Normalizer gọi Parse cho mọi bản ghi.
package syslog

import (
	"bytes"
	"fmt"
	"strconv"
	"time"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Format là định dạng header đã nhận ra.
type Format int

// Hai định dạng Phase 1. Bắt đầu từ 1: giá trị 0 là "chưa đặt" (quy-tac-code mục 7).
const (
	Format5424 Format = iota + 1
	Format3164
)

// Message là một bản ghi syslog đã tách header.
type Message struct {
	Format   Format
	Time     time.Time // zero khi header ghi NILVALUE "-" (RFC 5424)
	Hostname string    // rỗng khi NILVALUE
	AppName  string
	ProcID   string
	MsgID    string          // chỉ RFC 5424
	Msg      logging.RawLine // trỏ vào bản ghi gốc, không sao chép; tự che khi vào slog hay fmt (T-17)
}

// Detect nhận ra định dạng theo phần đầu bản ghi: "<PRI>1 " là RFC 5424; còn lại là họ RFC 3164 khi
// phần đầu (sau "<PRI>" nếu có) là giờ kiểu BSD ("Dec 24 …") hay giờ RFC 3339. Hai dạng không có PRI
// là dạng rsyslog ghi ra tệp, tức thứ bộ chuyển log đọc từ /var/log rồi gửi đi; Ubuntu 24.04 mặc định
// dùng giờ RFC 3339. Trả 0 khi không phải syslog.
func Detect(b []byte) Format {
	rest := b
	if len(b) > 0 && b[0] == '<' {
		_, r, err := pri(b)
		switch {
		case err != nil:
			return 0
		case bytes.HasPrefix(r, []byte("1 ")):
			return Format5424
		}
		rest = r
	}
	switch {
	case len(rest) >= 4 && isMonth(rest[:3]) && rest[3] == ' ', isISOStamp(rest):
		return Format3164
	default:
		return 0
	}
}

// isISOStamp báo b mở đầu bằng "2026-12-24T": đủ để phân biệt với tên tháng và với chữ thường. Phần
// còn lại của giờ do time.Parse kiểm.
func isISOStamp(b []byte) bool {
	if len(b) < 11 || b[4] != '-' || b[7] != '-' || b[10] != 'T' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		if b[i] < '0' || b[i] > '9' {
			return false
		}
	}
	return true
}

// Parse tách header theo định dạng Detect nhận ra. loc là múi giờ cấu hình của nguồn,
// receivedAt là lúc gateway nhận; cả hai chỉ dùng cho RFC 3164, vốn không có múi giờ và năm
// trong header. Trả lỗi bọc parsers.ErrSyntax khi bản ghi không phải syslog hợp lệ.
func Parse(b []byte, loc *time.Location, receivedAt time.Time) (Message, error) {
	switch Detect(b) {
	case Format5424:
		return Parse5424(b)
	case Format3164:
		return Parse3164(b, loc, receivedAt)
	default:
		return Message{}, fmt.Errorf("%w: no syslog header", parsers.ErrSyntax)
	}
}

// Parse5424 đọc <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD [MSG] (RFC 5424 mục 6).
// STRUCTURED-DATA bị bỏ qua: nguồn tự khai gì trong đó cũng được, mà danh tính chỉ lấy từ kết
// nối (ADR-0023, T-01); bản gốc vẫn còn nguyên ở raw_data.
func Parse5424(b []byte) (Message, error) {
	_, rest, err := pri(b)
	if err != nil {
		return Message{}, err
	}
	if !bytes.HasPrefix(rest, []byte("1 ")) {
		return Message{}, fmt.Errorf("%w: want version 1", parsers.ErrSyntax)
	}
	rest = rest[2:]

	var fields [5][]byte // TIMESTAMP HOSTNAME APP-NAME PROCID MSGID
	for i := range fields {
		var ok bool
		fields[i], rest, ok = bytes.Cut(rest, []byte(" "))
		if !ok || len(fields[i]) == 0 {
			return Message{}, fmt.Errorf("%w: short rfc5424 header", parsers.ErrSyntax)
		}
	}
	m := Message{
		Format:   Format5424,
		Hostname: nilValue(fields[1]),
		AppName:  nilValue(fields[2]),
		ProcID:   nilValue(fields[3]),
		MsgID:    nilValue(fields[4]),
	}
	if ts := string(fields[0]); ts != "-" {
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return Message{}, fmt.Errorf("%w: rfc5424 timestamp", parsers.ErrSyntax)
		}
		m.Time = t
	}

	rest, err = skipStructuredData(rest)
	if err != nil {
		return Message{}, err
	}
	if len(rest) > 0 {
		if rest[0] != ' ' {
			return Message{}, fmt.Errorf("%w: want space before msg", parsers.ErrSyntax)
		}
		rest = bytes.TrimPrefix(rest[1:], []byte("\xef\xbb\xbf")) // BOM của MSG UTF-8 (RFC 5424 mục 6.4)
	}
	m.Msg = rest
	return m, nil
}

// skipStructuredData bỏ qua "-" hoặc một chuỗi khối [..] liền nhau, tôn trọng ký tự thoát
// \] \" \\ trong PARAM-VALUE (RFC 5424 mục 6.3.3).
func skipStructuredData(b []byte) ([]byte, error) {
	if len(b) == 0 {
		return nil, fmt.Errorf("%w: missing structured data", parsers.ErrSyntax)
	}
	if b[0] == '-' {
		return b[1:], nil
	}
	for len(b) > 0 && b[0] == '[' {
		i, inQuote := 1, false
		for ; i < len(b); i++ {
			c := b[i]
			if c == '\\' && inQuote {
				i++ // bỏ ký tự được thoát
				continue
			}
			if c == '"' {
				inQuote = !inQuote
			}
			if c == ']' && !inQuote {
				break
			}
		}
		if i >= len(b) {
			return nil, fmt.Errorf("%w: unterminated structured data", parsers.ErrSyntax)
		}
		b = b[i+1:]
	}
	return b, nil
}

// Parse3164 đọc [<PRI>]TIMESTAMP [HOSTNAME] TAG[PID]: MSG (RFC 3164 mục 4.1). TIMESTAMP là
// "Mmm dd hh:mm:ss" hoặc RFC 3339; PRI vắng ở dòng đọc từ tệp. Giờ kiểu BSD không có năm và múi giờ:
// múi lấy theo loc, năm theo guessYear. Trả lỗi bọc parsers.ErrSyntax khi phần đầu không đúng dạng.
//
// HOSTNAME được vắng ở đúng một trường hợp: chữ đứng ngay sau giờ có dạng "tên[số]:". pfSense gửi dạng BSD như vậy
// (syslogd của FreeBSD không gửi tên máy). Không tên máy nào chứa "[", nên không có hai cách đọc; trước đây dòng như
// thế là lỗi, hay tệ hơn là đọc nhầm TAG thành tên máy.
func Parse3164(b []byte, loc *time.Location, receivedAt time.Time) (Message, error) {
	rest := b
	if len(b) > 0 && b[0] == '<' {
		var err error
		if _, rest, err = pri(b); err != nil {
			return Message{}, err
		}
	}
	var at time.Time
	if isISOStamp(rest) {
		stamp, after, ok := bytes.Cut(rest, []byte(" "))
		t, err := time.Parse(time.RFC3339Nano, string(stamp))
		if !ok || err != nil {
			return Message{}, fmt.Errorf("%w: rfc3339 timestamp", parsers.ErrSyntax)
		}
		at, rest = t, after
	} else {
		const stampLen = len(time.Stamp) // "Jan _2 15:04:05"
		if len(rest) < stampLen+1 || rest[stampLen] != ' ' {
			return Message{}, fmt.Errorf("%w: short rfc3164 timestamp", parsers.ErrSyntax)
		}
		if loc == nil {
			loc = time.UTC
		}
		ts, err := time.ParseInLocation(time.Stamp, string(rest[:stampLen]), loc)
		if err != nil {
			return Message{}, fmt.Errorf("%w: rfc3164 timestamp", parsers.ErrSyntax)
		}
		at, rest = guessYear(ts, loc, receivedAt), rest[stampLen+1:]
	}

	host, after, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(host) == 0 {
		return Message{}, fmt.Errorf("%w: missing rfc3164 hostname", parsers.ErrSyntax)
	}
	if isTagWithPID(host) {
		host = nil // chữ này là TAG: để nguyên rest cho phần đọc TAG
	} else {
		rest = after
	}
	end := bytes.IndexAny(rest, "[: ")
	if end <= 0 {
		return Message{}, fmt.Errorf("%w: missing rfc3164 tag", parsers.ErrSyntax)
	}
	m := Message{Format: Format3164, Hostname: string(host), AppName: string(rest[:end])}
	rest = rest[end:]
	if rest[0] == '[' {
		pid, after, ok := bytes.Cut(rest[1:], []byte("]"))
		if !ok {
			return Message{}, fmt.Errorf("%w: unterminated rfc3164 pid", parsers.ErrSyntax)
		}
		m.ProcID, rest = string(pid), after
	}
	if len(rest) == 0 || rest[0] != ':' {
		return Message{}, fmt.Errorf("%w: want colon after rfc3164 tag", parsers.ErrSyntax)
	}
	m.Msg = bytes.TrimPrefix(rest[1:], []byte(" "))

	m.Time = at
	return m, nil
}

// isTagWithPID báo b đúng dạng "tên[số]:", tức TAG kèm PID của RFC 3164: tên không rỗng, trong ngoặc là chữ số.
func isTagWithPID(b []byte) bool {
	if !bytes.HasSuffix(b, []byte("]:")) {
		return false
	}
	name, pid, ok := bytes.Cut(b[:len(b)-2], []byte("["))
	if !ok || len(name) == 0 || len(pid) == 0 {
		return false
	}
	for _, c := range pid {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// guessYear điền năm cho giờ kiểu BSD: trong năm trước, năm nay và năm sau của lúc nhận, lấy năm cho
// ra thời điểm gần lúc nhận nhất. Nhờ vậy dòng 31/12 nhận ngày 1/1 thuộc năm cũ, dòng 1/1 của máy
// chạy nhanh vài phút thuộc năm mới, và máy sai đồng hồ vài ngày hay vài tháng cho ra giờ lệch đúng
// chừng đó, để Normalizer thấy và gắn cờ (T-28). Luật cũ lùi một năm khi giờ đi trước hơn một ngày
// biến một máy chạy nhanh hai ngày thành dòng của năm ngoái, không cờ nào. Cái mất: dòng cũ hơn sáu
// tháng bị đọc thành giờ tương lai, và cũng bị gắn cờ.
func guessYear(ts time.Time, loc *time.Location, receivedAt time.Time) time.Time {
	year := receivedAt.In(loc).Year()
	var best time.Time
	for y := year - 1; y <= year+1; y++ {
		t := time.Date(y, ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, loc)
		if best.IsZero() || t.Sub(receivedAt).Abs() < best.Sub(receivedAt).Abs() {
			best = t
		}
	}
	return best
}

// pri đọc "<PRI>" với PRI 0..191 (RFC 5424 mục 6.2.1) và trả phần còn lại.
func pri(b []byte) (int, []byte, error) {
	if len(b) < 3 || b[0] != '<' {
		return 0, nil, fmt.Errorf("%w: missing pri", parsers.ErrSyntax)
	}
	end := bytes.IndexByte(b[:min(len(b), 5)], '>')
	if end < 2 {
		return 0, nil, fmt.Errorf("%w: missing pri", parsers.ErrSyntax)
	}
	v, err := strconv.Atoi(string(b[1:end]))
	if err != nil || v < 0 || v > 191 {
		return 0, nil, fmt.Errorf("%w: pri out of range", parsers.ErrSyntax)
	}
	return v, b[end+1:], nil
}

func nilValue(b []byte) string {
	if len(b) == 1 && b[0] == '-' {
		return ""
	}
	return string(b)
}

var months = [...]string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

func isMonth(b []byte) bool {
	for _, m := range months {
		if string(b) == m {
			return true
		}
	}
	return false
}
