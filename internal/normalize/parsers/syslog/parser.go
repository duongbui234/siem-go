package syslog

import (
	"context"
	"fmt"

	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// Parser là parser "syslog5424" hoặc "syslog3164": nguồn gửi syslog mà chưa có parser theo
// ứng dụng. Sự kiện ra là Base Event không có parse_error, mang máy và ứng dụng đọc được từ
// header; nội dung MSG chỉ nằm ở raw_data (06-5 mục 2.3).
type Parser struct {
	format Format
}

var _ parsers.Parser = Parser{}

// New5424 trả parser "syslog5424".
func New5424() Parser { return Parser{format: Format5424} }

// New3164 trả parser "syslog3164".
func New3164() Parser { return Parser{format: Format3164} }

// Name trả tên parser như ghi trong cấu hình nguồn.
func (p Parser) Name() string {
	if p.format == Format3164 {
		return "syslog3164"
	}
	return "syslog5424"
}

// Version trả phiên bản đầu ra của parser. syslog3164 lên 1.1.0 khi nhận thêm dòng không có PRI,
// giờ RFC 3339, và đổi cách đoán năm; 1.2.0 khi nhận dòng "giờ tên[pid]:" không có tên máy. syslog5424
// không đổi.
func (p Parser) Version() string {
	if p.format == Format3164 {
		return "1.2.0"
	}
	return "1.0.0"
}

// Format báo parser đọc chữ: nếu dòng tới bị bọc trong JSON thì Normalizer bóc trước (ADR-0040).
func (Parser) Format() parsers.Format { return parsers.Text }

// Parse tách header đúng định dạng của parser; định dạng khác là lỗi cú pháp.
func (p Parser) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	var (
		m   Message
		err error
	)
	switch p.format {
	case Format3164:
		m, err = Parse3164(in.Payload, in.Location, in.ReceivedAt)
	case Format5424:
		m, err = Parse5424(in.Payload)
	default:
		return ocsf.Event{}, fmt.Errorf("%w: parser format not set", parsers.ErrSyntax)
	}
	if err != nil {
		return ocsf.Event{}, err
	}
	return BaseEvent(m), nil
}

// BaseEvent dựng Base Event từ header đã đọc: dùng cho parser syslog thuần và cho phần đã
// đọc được khi parser theo ứng dụng hỏng ở MSG (06-1 mục 5.6).
func BaseEvent(m Message) ocsf.Event {
	ev := ocsf.Event{Time: parsers.UnixMilli(m.Time)}
	if m.Hostname != "" {
		ev.Device = &ocsf.Device{Hostname: m.Hostname}
	}
	unmapped := map[string]string{}
	for k, v := range map[string]string{"app_name": m.AppName, "proc_id": m.ProcID, "msg_id": m.MsgID} {
		if v != "" {
			unmapped[k] = v
		}
	}
	if len(unmapped) > 0 {
		ev.Unmapped = unmapped
	}
	return ev
}
