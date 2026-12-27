package notify

import (
	"regexp"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/localtime"
)

// Cách viết giờ trong một tin (ADR-0048, LLD 07 mục 3.8). Thư và tin cho người theo múi giờ của bản cài. Webhook thì
// giữ nguyên từng byte đã có: thân JSON của nó mang cả tiêu đề lẫn thân tin, và bên nhận là máy.

// clock là cách viết giờ của một kênh. Giá trị zero là của webhook: những dạng UTC đã dùng từ trước. Dùng chung giữa
// các goroutine được: không đổi sau khi tạo.
type clock struct{ zone *time.Location }

// wireClock là đồng hồ của webhook.
var wireClock = clock{}

// clockFor trả đồng hồ của một kênh loại kind, khi bản cài khai múi giờ zone (rỗng là UTC).
func clockFor(kind Kind, zone string) clock {
	if kind == Webhook {
		return wireClock
	}
	return clock{localtime.Zone(zone)}
}

// full viết một mốc đứng trong câu.
func (c clock) full(t time.Time) string {
	if c.zone == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return localtime.Format(t, c.zone)
}

// brief viết mốc đầu dòng của một tin gom.
func (c clock) brief(t time.Time) string {
	if c.zone == nil {
		return t.UTC().Format("02/01 15:04Z")
	}
	return localtime.Format(t, c.zone)
}

// rfc3339 tìm mốc RFC 3339 nằm trong một câu chữ.
var rfc3339 = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)

// prose đổi các mốc RFC 3339 nằm sẵn trong câu chữ của một sự cố sang cách viết của kênh. Phải đổi ở đây vì câu đó do
// monitor và detect viết sẵn rồi cất vào bảng, và payload của webhook chép nguyên nó. Đổi cách viết, không đổi thời
// điểm; chữ không đọc được thành giờ thì để nguyên.
func (c clock) prose(s string) string {
	if c.zone == nil {
		return s
	}
	return rfc3339.ReplaceAllStringFunc(s, func(found string) string {
		t, err := time.Parse(time.RFC3339, found)
		if err != nil {
			return found
		}
		return c.full(t)
	})
}
