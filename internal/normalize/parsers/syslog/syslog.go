// Package syslog tách header syslog RFC 5424 và RFC 3164 khỏi phần thông điệp, để parser
// theo ứng dụng (sshd) chỉ phải đọc MSG (06-5 mục 2.2 quy tắc 4, 5; TD-09).
//
// Gói không cấp phát chuỗi cho MSG: Msg trỏ vào byte của bản ghi gốc, đường nóng của
// Normalizer gọi Parse cho mọi bản ghi.
package syslog

import (
	"bytes"
	"fmt"
	"strconv"
	"time"

	"github.com/duongbui234/mini-siem/internal/normalize/parsers"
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
	MsgID    string // chỉ RFC 5424
	Msg      []byte // trỏ vào bản ghi gốc, không sao chép
}

// Detect nhận ra định dạng theo phần đầu bản ghi: "<PRI>1 " là RFC 5424, "<PRI>" rồi tên
// tháng là RFC 3164 (06-5 mục 2.2). Trả 0 khi không phải syslog.
func Detect(b []byte) Format {
	_, rest, err := pri(b)
	switch {
	case err != nil:
		return 0
	case bytes.HasPrefix(rest, []byte("1 ")):
		return Format5424
	case len(rest) >= 3 && isMonth(rest[:3]):
		return Format3164
	default:
		return 0
	}
}

// Parse tách header theo định dạng Detect nhận ra. loc là múi giờ cấu hình của nguồn,
// receivedAt là lúc gateway nhận; cả hai chỉ dùng cho RFC 3164, vốn không có múi giờ và năm
// (06-1 mục 2). Trả lỗi bọc parsers.ErrSyntax khi bản ghi không phải syslog hợp lệ.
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
// STRUCTURED-DATA bị bỏ qua: nó có thể mang tenant do nguồn tự khai (TD-02), và tenant chỉ
// lấy từ danh tính kết nối (ADR-0003); bản gốc vẫn còn nguyên ở raw_data.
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

// Parse3164 đọc <PRI>Mmm dd hh:mm:ss HOSTNAME TAG[PID]: MSG (RFC 3164 mục 4.1).
// Năm lấy theo receivedAt trong múi giờ loc; ra thời điểm sau receivedAt hơn 1 ngày thì lùi
// một năm, để log 31/12 nhận ngày 1/1 không nhảy sang cuối năm sau (06-1 mục 2).
func Parse3164(b []byte, loc *time.Location, receivedAt time.Time) (Message, error) {
	_, rest, err := pri(b)
	if err != nil {
		return Message{}, err
	}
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
	rest = rest[stampLen+1:]

	host, rest, ok := bytes.Cut(rest, []byte(" "))
	if !ok || len(host) == 0 {
		return Message{}, fmt.Errorf("%w: missing rfc3164 hostname", parsers.ErrSyntax)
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

	recv := receivedAt.In(loc)
	t := time.Date(recv.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, loc)
	if t.After(receivedAt.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	m.Time = t
	return m, nil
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
