package loggen

import (
	"encoding/xml"
	"strconv"
	"strings"
	"time"
)

// Sự kiện Windows mà loggen sinh có đúng dạng XML của EvtRenderEventXml (thứ Fluent Bit gửi khi bật
// render_event_as_xml), để parser "windows" đi kèm đọc được. Chỉ có những phần parser đọc: bên phát, mã sự kiện, giờ,
// kênh, tên máy và các trường dữ liệu. Sự kiện thật còn nhiều trường nữa; bộ đọc không cần chúng.

// Kênh và bên phát của ba loại sự kiện loggen sinh.
const (
	channelSecurity = "Security"
	channelSysmon   = "Microsoft-Windows-Sysmon/Operational"

	providerAudit    = "Microsoft-Windows-Security-Auditing"
	providerEventlog = "Microsoft-Windows-Eventlog"
	providerSysmon   = "Microsoft-Windows-Sysmon"
)

// winField là một cặp tên, giá trị trong EventData. Dùng slice chứ không dùng map để thứ tự trường cố định: cùng seed
// phải ra đúng cùng byte (TestOnce_Deterministic).
type winField struct{ name, value string }

// winEvent mô tả một sự kiện Windows trước khi viết thành XML.
type winEvent struct {
	time     time.Time
	computer string
	channel  string
	provider string
	id       int
	// userData khác rỗng thì các trường nằm trong <UserData><userData>…, không trong <EventData>: sự kiện 1102 (xoá
	// nhật ký) là loại đó.
	userData string
	fields   []winField
}

// xmlText viết s thành chữ đặt được trong XML, kể cả trong thuộc tính. Dòng lệnh và đường dẫn mang dấu nháy, "<" hay
// "&", nên không ghép chuỗi trần.
func xmlText(b *strings.Builder, s string) {
	// EscapeText chỉ lỗi khi bên ghi lỗi, mà strings.Builder không bao giờ lỗi.
	_ = xml.EscapeText(b, []byte(s))
}

// xml viết sự kiện thành một dòng XML. Không có '\n': EscapeText đổi xuống dòng trong giá trị thành "&#xA;".
func (e winEvent) xml() string {
	var b strings.Builder
	b.WriteString("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='")
	b.WriteString(e.provider)
	b.WriteString("'/><EventID>")
	b.WriteString(strconv.Itoa(e.id))
	b.WriteString("</EventID><TimeCreated SystemTime='")
	b.WriteString(e.time.UTC().Format("2006-01-02T15:04:05.0000000Z")) // Windows ghi giờ UTC, bảy chữ số lẻ
	b.WriteString("'/><Channel>")
	b.WriteString(e.channel)
	b.WriteString("</Channel><Computer>")
	xmlText(&b, e.computer)
	b.WriteString("</Computer></System>")
	open, end := "<EventData>", "</EventData>"
	if e.userData != "" {
		open, end = "<UserData><"+e.userData+">", "</"+e.userData+"></UserData>"
	}
	b.WriteString(open)
	for _, f := range e.fields {
		tag, closing := "<Data Name='"+f.name+"'>", "</Data>"
		if e.userData != "" { // trong UserData, tên trường là tên phần tử
			tag, closing = "<"+f.name+">", "</"+f.name+">"
		}
		b.WriteString(tag)
		xmlText(&b, f.value)
		b.WriteString(closing)
	}
	b.WriteString(end)
	b.WriteString("</Event>")
	return b.String()
}

// record đóng sự kiện thành Record loại kind. Host là tên máy ghi trong XML, nên đáp án và sự kiện đã chuẩn hoá
// (device.hostname) khớp nhau.
func (e winEvent) record(kind Kind) Record {
	return Record{
		Time:     e.time,
		Host:     e.computer,
		App:      e.provider,
		Facility: FacilityUser,
		Severity: SeverityInfo,
		Kind:     kind,
		Message:  e.xml(),
	}
}

// sysmonRecord dựng một sự kiện Sysmon mã id lúc t trên máy host. Dùng chung cho nhiễu nền và kịch bản, để hai bên có
// cùng định dạng.
func sysmonRecord(t time.Time, host string, id int, fields ...winField) Record {
	return winEvent{time: t, computer: host, channel: channelSysmon, provider: providerSysmon, id: id, fields: fields}.
		record(KindSysmon)
}

// securityRecord dựng một sự kiện kênh Security mã id, do bên phát Security-Auditing ghi.
func securityRecord(t time.Time, host string, id int, fields ...winField) Record {
	return winEvent{time: t, computer: host, channel: channelSecurity, provider: providerAudit, id: id, fields: fields}.
		record(KindWindows)
}
