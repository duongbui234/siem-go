// Package localtime là múi giờ của bản cài và cách viết giờ cho người đọc (ADR-0048). Một bản cài có một múi giờ,
// khai bằng `siemctl install timezone`, nằm ở siem.install.time_zone; web, câu "vì sao", thư và tin in theo nó, luôn
// kèm độ lệch. JSON, kiểm toán, bản lưu và cửa sổ của luật vẫn là UTC, nên không đi qua gói này.
package localtime

import (
	"errors"
	"fmt"
	"time"
	// Bảng múi giờ nằm luôn trong binary: image của siem-go không có /usr/share/zoneinfo. Máy có bảng riêng thì Go
	// dùng bảng của máy trước. Go khuyên nhập ở gói main; ta nhập ở đây vì đây là gói internal và binary nào đọc múi
	// giờ cũng phải có bảng: để ở main thì một binary mới quên nhập là giờ lặng lẽ thành UTC trong image.
	_ "time/tzdata"
)

// layout là dạng giờ cho người đọc: ngày/tháng giờ:phút và độ lệch, ví dụ "28/12 09:06 +07:00". "-07:00" chứ không
// "Z07:00", nên UTC in "+00:00": người đọc không phải biết "Z" nghĩa là gì.
const layout = "02/01 15:04 -07:00"

// ErrUnknownZone là tên múi giờ bản cài không dùng được.
var ErrUnknownZone = errors.New("unknown time zone: want an IANA name like Asia/Ho_Chi_Minh, or UTC")

// Load trả múi giờ tên name, dùng lúc khai (siemctl). name rỗng là chưa khai, tức UTC.
//
// "Local" và "localtime" bị từ chối dù thư viện đọc được: chúng là giờ của chính máy đang chạy, nên api, jobs và
// siemctl trên ba máy sẽ hiểu cùng một giá trị thành ba múi giờ.
//
// Mỗi lần gọi đọc lại bảng múi giờ. Chỗ gọi là một lượt gửi tin hay một trang web, không phải đường nóng.
func Load(name string) (*time.Location, error) {
	if name == "Local" || name == "localtime" {
		return nil, fmt.Errorf("%w: %q follows the clock of whichever machine runs it", ErrUnknownZone, name)
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("%w: %q", ErrUnknownZone, name)
	}
	return loc, nil
}

// Zone như Load nhưng cho chỗ chỉ để hiện: tên không đọc được thì là UTC. Không báo lỗi vì không ai bị lừa (giờ nào
// cũng in kèm độ lệch) và một trang cảnh báo không nên hỏng vì một cài đặt hiển thị. Tên hỏng chỉ vào được bảng khi ai
// đó sửa thẳng bằng SQL, vì siemctl kiểm bằng Load.
func Zone(name string) *time.Location {
	loc, err := Load(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

// Format viết t theo giờ loc. Độ lệch là của đúng thời điểm t, nên giờ mùa hè đúng cả với chuyện đã qua.
func Format(t time.Time, loc *time.Location) string {
	return t.In(loc).Format(layout)
}
