package query_test

import (
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestPlan_OnlyGrows: điều kiện sau stats "chỉ lớn lên" khi thêm sự kiện vào một nhóm không làm nó từ đúng thành sai.
// Luật chạy có điều kiện như vậy thì báo ngay trên cửa sổ đang mở; còn lại phải chờ cửa sổ đóng. Nhận nhầm một điều
// kiện là chỉ lớn lên là báo động giả không rút lại được, nên mọi ca không chắc đều phải ra false.
func TestPlan_OnlyGrows(t *testing.T) {
	t.Parallel()
	const count = "* | stats count() as n by src_endpoint.ip"
	for _, tc := range []struct {
		src  string
		want bool
	}{
		{"*", true},
		{count, true},
		{count + " | where n > 5", true},
		{count + " | where n >= 5", true},
		{count + " | where n < 5", false},
		{count + " | where n <= 5", false},
		{count + " | where n = 5", false},
		{count + " | where n != 5", false},
		{count + " | where NOT n > 5", false},
		{count + " | where n > 5 n < 50", false},
		{count + " | where n > 5 OR n < 2", false},
		{count + " | where n > 5 OR n > 50", true},
		// Trường của by không đổi trong một nhóm, so kiểu gì cũng được.
		{count + " | where n > 5 NOT src_endpoint.ip=10.0.0.1", true},
		{count + " | where n > 5 src_endpoint.ip!=10.0.0.1", true},
		{count + ` | where n > 5 cidr_match("10.0.0.0/8", src_endpoint.ip)`, true},
		{"* | stats count(user.name) as n by src_endpoint.ip | where n > 5", true},
		{`* | stats count(eval(status_id=2)) as n by src_endpoint.ip | where n > 5`, true},
		{"* | stats dc(user.name) as u by src_endpoint.ip | where u > 3", true},
		{"* | stats dc(user.name) as u by src_endpoint.ip | where u < 3", false},
		{"* | stats max(src_endpoint.port) as hi by src_endpoint.ip | where hi > 1024", true},
		{"* | stats max(src_endpoint.port) as hi by src_endpoint.ip | where hi < 1024", false},
		// max của trường chữ: số đứng trước chữ, nên thêm một giá trị chữ làm "hi > 5" thôi đúng.
		{"* | stats max(user.name) as hi by src_endpoint.ip | where hi > 5", false},
		{"* | stats max(unmapped.bytes) as hi by src_endpoint.ip | where hi > 5", false},
		{"* | stats min(src_endpoint.port) as lo by src_endpoint.ip | where lo < 1024", true},
		{"* | stats min(src_endpoint.port) as lo by src_endpoint.ip | where lo <= 1024", true},
		{"* | stats min(src_endpoint.port) as lo by src_endpoint.ip | where lo > 1024", false},
		// sum âm được, avg và phân vị lên xuống, values và first, last đổi theo sự kiện mới.
		{"* | stats sum(src_endpoint.port) as s by src_endpoint.ip | where s > 5", false},
		{"* | stats avg(src_endpoint.port) as a by src_endpoint.ip | where a > 5", false},
		{"* | stats p95(src_endpoint.port) as p by src_endpoint.ip | where p > 5", false},
		{"* | stats values(user.name) as v by src_endpoint.ip | where v = root", false},
		{"* | stats first(user.name) as f by src_endpoint.ip | where f = root", false},
		{"* | stats count() as n, avg(src_endpoint.port) as a by src_endpoint.ip | where n > 5 a > 5", false},
		{"* | stats count() as n, avg(src_endpoint.port) as a by src_endpoint.ip | where n > 5", true},
		// Hàm đọc cột gộp: không xét được, coi như đổi được.
		{count + ` | where len(n) > 1`, false},
	} {
		plan, err := query.Compile(tc.src)
		if err != nil {
			t.Errorf("%s: %v", tc.src, err)
			continue
		}
		if got := plan.OnlyGrows(); got != tc.want {
			t.Errorf("%s: OnlyGrows = %v, muốn %v", tc.src, got, tc.want)
		}
	}
}
