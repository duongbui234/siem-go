package query_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestMatchEvent: bộ lọc của câu chạy trên một sự kiện cho bằng tên trường cho đúng câu trả lời mà lần chạy thật cho:
// IP được viết theo một dạng, chữ so gập hoa thường, trường không khai là thiếu, và trường unmapped đọc được.
func TestMatchEvent(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, src string
		event     map[string]string
		want      bool
	}{
		{"khớp", "class_uid=3002 status_id=2", map[string]string{"class_uid": "3002", "status_id": "2"}, true},
		{"thiếu trường là không khớp", "class_uid=3002", nil, false},
		{"thiếu trường thì != đúng", "user.name!=root", nil, true},
		{"IP IPv4 gói trong IPv6", "src_endpoint.ip=45.9.1.2", map[string]string{"src_endpoint.ip": "::ffff:45.9.1.2"}, true},
		{"CIDR", "src_endpoint.ip=10.0.0.0/8", map[string]string{"src_endpoint.ip": "10.1.2.3"}, true},
		{"IP :: là thiếu", "src_endpoint.ip=*", map[string]string{"src_endpoint.ip": "::"}, false},
		{"số viết kiểu khác", "status_id=2", map[string]string{"status_id": "02"}, true},
		{"cổng 0 là thiếu", "src_endpoint.port=*", map[string]string{"src_endpoint.port": "0"}, false},
		{"chữ gập hoa thường", "device.hostname=web01", map[string]string{"device.hostname": "WEB01"}, true},
		{"tìm từ trong raw_data", "failed", map[string]string{"raw_data": "Failed password"}, true},
		{"unmapped", "unmapped.tag=prod", map[string]string{"unmapped.tag": "prod"}, true},
		{"unmapped khác khoá", "unmapped.tag=prod", map[string]string{"unmapped.env": "prod"}, false},
		{"where trước stats gộp vào bộ lọc", "* | where status_id > 1 | stats count() by src_endpoint.ip", map[string]string{"status_id": "2"}, true},
		{"where sau stats không tính", "* | stats count() as n by src_endpoint.ip | where n >= 10", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan, err := query.Compile(tc.src)
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			got, err := plan.MatchEvent(tc.event)
			if err != nil || got != tc.want {
				t.Errorf("MatchEvent(%v) = %v, %v; muốn %v", tc.event, got, err, tc.want)
			}
		})
	}
}

// TestMatchEvent_BadField: trường lạ hay giá trị sai kiểu là lỗi nêu tên trường, không phải "không khớp": một sự kiện
// giả viết sai mà im lặng không khớp thì dòng no_match của nó chẳng thử gì cả.
func TestMatchEvent_BadField(t *testing.T) {
	t.Parallel()
	plan, err := query.Compile("status_id=2")
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	for name, event := range map[string]map[string]string{
		`unknown field "user"`:      {"user": "a"},
		`unknown field "count"`:     {"count": "1"},
		`unknown field "unmapped."`: {"unmapped.": "1"},
		"status_id":                 {"status_id": "hai"},
		"src_endpoint.ip":           {"src_endpoint.ip": "a.b"},
		"event_id":                  {"event_id": "xyz"},
		"src_endpoint.port":         {"src_endpoint.port": "-"},
	} {
		if _, err := plan.MatchEvent(event); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("MatchEvent(%v) lỗi = %v, muốn nêu %q", event, err, name)
		}
	}
}
