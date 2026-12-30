//go:build integration

package e2e_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestE2E_Lookup: trọn đường của bảng tra qua các tiến trình thật của bản cài một tiến trình. "siemctl lookup load" nạp
// danh sách, luật tức thời dùng "lookup" chỉ cảnh báo địa chỉ có trong danh sách, sự kiện phát hiện ghi số bản của danh
// sách đã tra, và api chạy "inputlookup" cho người có quyền xem luật. Đây là chỗ duy nhất thử phần nối ở app: jobs chép
// danh sách xuống ClickHouse rồi cho nó chạy, matcher và api thấy bản mới, và câu đếm tra ngay trong kho.
func TestE2E_Lookup(t *testing.T) {
	t.Parallel()
	rules := t.TempDir()
	rule := "id: ip-xau\nversion: 1\nname: Đăng nhập hỏng từ IP xấu\nseverity: high\nmode: alert\nkind: realtime\n" +
		"entity: [user.name]\nquery: \"class_uid=3002 status_id=2 | lookup ip_rieng src_endpoint.ip as x | where x.nguon=*\"\n"
	if err := os.WriteFile(filepath.Join(rules, "ip-xau.yaml"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	in := newInstall(t, rules)
	list := filepath.Join(t.TempDir(), "ip_rieng.csv")
	if err := os.WriteFile(list, []byte("ip,nguon\n45.9.1.0/24,thu\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Nạp trước khi chạy: luật đã nằm trong bảng từ lúc cài, và matcher bỏ nó tới khi thấy bảng. Chưa có jobs nên không
	// đợi bản lên "ready".
	in.siemctl(t, "lookup", "load", "ip_rieng", list, "-kind", "ip", "-wait", "0")
	in.apiKey, _ = in.siemctl(t, "apikey", "create", "script-lookup", "-user", "truc-1",
		"-perm", "alerts.read", "-perm", "events.search", "-perm", "rules.read", "-expires-in", "1d")
	run := in.start(t)

	// Matcher chỉ khớp sự kiện đi qua sau khi nó thấy bảng, nên gửi lại mỗi vài giây tới khi có cảnh báo.
	var sent time.Time
	eventually(t, "cảnh báo cho địa chỉ trong danh sách", time.Minute, func() bool {
		if time.Since(sent) > 2*time.Second {
			var lines strings.Builder
			for user, ip := range map[string]string{"sach": "198.51.100.7", "xau": "45.9.1.2"} {
				fmt.Fprintf(&lines, "<86>1 %s web01 sshd 2211 - - Failed password for %s from %s port 40000 ssh2\n",
					time.Now().UTC().Format(time.RFC3339Nano), user, ip)
			}
			run.sendRaw(t, []byte(lines.String()))
			sent = time.Now()
		}
		return slices.Contains(run.alertedUsers(t), "xau")
	})

	// query chạy một câu qua REST tới khi xong và trả thân trạng thái cùng thân trang kết quả đầu.
	query := func(q string) (status, page string) {
		t.Helper()
		encoded, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		url := "http://" + run.api + "/v1/searches"
		posted := request(t, http.DefaultClient, http.MethodPost, url, in.apiKey, "application/json",
			`{"query":`+string(encoded)+`,"earliest":"-1h","latest":"now"}`, http.StatusAccepted)
		var created struct {
			SearchID string `json:"search_id"`
		}
		if err := json.Unmarshal([]byte(posted), &created); err != nil {
			t.Fatalf("POST /v1/searches trả %q: %v", posted, err)
		}
		eventually(t, "câu "+q+" xong", time.Minute, func() bool {
			status = request(t, http.DefaultClient, http.MethodGet, url+"/"+created.SearchID, in.apiKey, "", "", http.StatusOK)
			if strings.Contains(status, `"state":"failed"`) {
				t.Fatalf("câu %s hỏng: %s", q, status)
			}
			return strings.Contains(status, `"state":"done"`)
		})
		return status, request(t, http.DefaultClient, http.MethodGet, url+"/"+created.SearchID+"/results", in.apiKey, "", "", http.StatusOK)
	}

	status, page := query("| inputlookup ip_rieng")
	if !strings.Contains(status, `"lookups":[{"table":"ip_rieng","version":1}]`) || !strings.Contains(page, `["45.9.1.0/24","thu"]`) {
		t.Errorf("inputlookup: %s %s", status, page)
	}
	// Đúng một địa chỉ trong hai nằm trong danh sách, và câu đi qua lookup của api.
	var found string
	eventually(t, "sự kiện đăng nhập vào kho", time.Minute, func() bool {
		_, found = query("class_uid=3002 | lookup ip_rieng src_endpoint.ip as x | where x.nguon=* | table user.name, x.ip")
		return strings.Contains(found, `["xau","45.9.1.0/24"]`)
	})
	if strings.Contains(found, "sach") {
		t.Errorf("lookup giữ cả địa chỉ không có trong danh sách: %s", found)
	}
	// Câu đếm gom theo cột khoá của bảng chạy ngay trong ClickHouse bằng dictionary mà jobs vừa tạo.
	_, counted := query("class_uid=3002 status_id=2 | lookup ip_rieng src_endpoint.ip as x | where x.nguon=* | stats count by x.ip")
	if !strings.Contains(counted, `["45.9.1.0/24",`) || strings.Contains(counted, "198.51.100.7") {
		t.Errorf("đếm theo dải: %s", counted)
	}
	eventually(t, "sự kiện phát hiện ghi bản của danh sách", time.Minute, func() bool {
		_, page := query("class_uid=2004 unmapped.lookups=* | table unmapped.lookups")
		return strings.Contains(page, `["ip_rieng@1"]`)
	})
}
