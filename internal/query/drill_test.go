package query_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// Câu dựng từ luật của một cảnh báo phải lọc đúng những gì luật đã đếm: bộ lọc của luật, từng thực thể, đúng cửa
// sổ. Mỗi ca so nguyên chuỗi in ra, rồi biên dịch lại và so lần nữa, vì chính chuỗi đó được đem đi chạy.
func TestNarrow(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("ICT", 7*60*60)
	from := time.Date(2026, 12, 28, 9, 0, 0, 0, zone)
	to := time.Date(2026, 12, 28, 9, 5, 0, 500_000_000, zone)
	const window = "earliest=2026-12-28T09:00:00+07:00 latest=2026-12-28T09:05:00.5+07:00 "

	for _, tc := range []struct {
		name  string
		rule  string
		conds []query.Condition
		want  string
	}{
		{
			name:  "bỏ stats và where sau stats",
			rule:  "status_id=2 | stats count() as n by src_endpoint.ip | where n>=10",
			conds: []query.Condition{{Field: "src_endpoint.ip", Value: "10.0.0.1"}},
			want:  window + "status_id=2 src_endpoint.ip=10.0.0.1 source_id!=findings",
		},
		{
			name:  "bộ lọc OR được đóng ngoặc",
			rule:  "user.name=root OR user.name=admin | stats count() by src_endpoint.ip",
			conds: []query.Condition{{Field: "src_endpoint.ip", Value: "::1"}},
			want:  window + "(user.name=root OR user.name=admin) src_endpoint.ip=::1 source_id!=findings",
		},
		{
			name: "luật đếm mọi sự kiện, hai thực thể",
			rule: "* | stats count() by user.name, src_endpoint.ip",
			conds: []query.Condition{
				{Field: "user.name", Value: `a "b" \c`},
				{Field: "src_endpoint.ip", Value: "10.0.0.1"},
			},
			want: window + `user.name="a \"b\" \\c" src_endpoint.ip=10.0.0.1 source_id!=findings`,
		},
		{
			name:  "giá trị giả làm cú pháp vẫn chỉ là một giá trị",
			rule:  "* | stats count() by user.name",
			conds: []query.Condition{{Field: "user.name", Value: "x OR user.name=*"}},
			want:  window + `user.name="x OR user.name=*" source_id!=findings`,
		},
		{
			name:  "thực thể bị cắt",
			rule:  "status_id=2 | stats count() by user.name",
			conds: []query.Condition{{Field: "user.name", Value: "aaaa", Prefix: true}},
			want:  window + "status_id=2 user.name STARTSWITH aaaa source_id!=findings",
		},
		{
			name: "không còn điều kiện nào",
			rule: "* | stats count() by user.name",
			want: window + "source_id!=findings",
		},
		{
			name:  "sự kiện thiếu trường thực thể",
			rule:  "status_id=2 | stats count() by src_endpoint.ip",
			conds: []query.Condition{{Field: "src_endpoint.ip", Value: ""}},
			want:  window + `status_id=2 src_endpoint.ip="" source_id!=findings`,
		},
		{
			name:  "giữ nguyên phép tìm từ và trường unmapped của luật",
			rule:  `"failed password" unmapped.sshd.method=password | stats count() by user.name`,
			conds: []query.Condition{{Field: "user.name", Value: "root"}},
			want:  window + `"failed password" unmapped.sshd.method=password user.name=root source_id!=findings`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := query.Narrow(tc.rule, tc.conds, from, to)
			if err != nil {
				t.Fatalf("Narrow: %v", err)
			}
			if got != tc.want {
				t.Errorf("Narrow ra\n %s\nmuốn\n %s", got, tc.want)
			}
			plan, err := query.Compile(got)
			if err != nil {
				t.Fatalf("câu in ra không biên dịch được: %v", err)
			}
			if plan.String() != got {
				t.Errorf("biên dịch lại ra %s", plan.String())
			}
			r := plan.Range(query.TimeRange{}, time.Time{})
			if !r.From.Equal(from) || !r.To.Equal(to) {
				t.Errorf("khoảng %v - %v, muốn %v - %v", r.From, r.To, from, to)
			}
		})
	}
}

// Không dựng được thì lỗi, không bao giờ trả một câu lọc rộng hơn mà không nói.
func TestNarrow_Errors(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	long := strings.Repeat("a", 5<<10)
	for name, tc := range map[string]struct {
		rule  string
		conds []query.Condition
	}{
		"luật không biên dịch được": {rule: "user.nam=1"},
		"trường lạ":                 {rule: "*", conds: []query.Condition{{Field: "no.such", Value: "x"}}},
		"trường unmapped":           {rule: "*", conds: []query.Condition{{Field: "unmapped.x", Value: "x"}}},
		"câu dài quá trần": {rule: "*", conds: []query.Condition{
			{Field: "user.name", Value: long}, {Field: "device.hostname", Value: long},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got, err := query.Narrow(tc.rule, tc.conds, now, now.Add(time.Minute)); err == nil {
				t.Errorf("Narrow ra %q, muốn lỗi", got)
			}
		})
	}
}

// Liên kết "lọc theo giá trị này" chỉ được có khi câu của nó đúng là so trường đó với đúng giá trị đó.
func TestEquals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		field, value, want string // want rỗng: không tạo được liên kết
	}{
		{"user.name", "root", "user.name=root"},
		{"user.name", "a b", `user.name="a b"`},
		{"user.name", `a"b\c`, `user.name="a\"b\\c"`},
		{"user.name", "web*", `user.name="web*"`},
		{"user.name", "10.0.0.0/8", `user.name="10.0.0.0/8"`},
		{"user.name", "dòng một\ndòng hai", "user.name=\"dòng một\ndòng hai\""},
		{"src_endpoint.ip", "2001:db8::1", "src_endpoint.ip=2001:db8::1"},
		{"src_endpoint.port", "22", "src_endpoint.port=22"},
		{"event_id", strings.Repeat("0a", 16), "event_id=" + strings.Repeat("0a", 16)},
		{"unmapped.sshd.method", "password", "unmapped.sshd.method=password"},
		{"unmapped.sig", "1010", "unmapped.sig=1010"},
		{"unmapped.a b", "x", ""},
		{"unmapped.a OR user.name", "x", ""},
		{"unmapped.a=b", "x", ""},
		{"unmapped.", "x", ""},
		{"http_url", "/x", ""},
		{"user.name", "", ""},
		{"raw_data", strings.Repeat("a", 9<<10), ""},
	} {
		t.Run(tc.field+"="+tc.value[:min(len(tc.value), 20)], func(t *testing.T) {
			t.Parallel()
			got, ok := query.Equals(tc.field, tc.value)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("Equals(%q, %.40q) = %.80q, %v; muốn %.80q", tc.field, tc.value, got, ok, tc.want)
			}
		})
	}
}

// Trang sự kiện phải thấy đúng các giá trị mà câu "unmapped.<khoá>=…" so được, và vẫn thấy khoá không so được.
func TestUnmappedKeys(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want []query.UnmappedKey
		ok   bool
	}{
		"rỗng": {raw: "", ok: true},
		"đủ kiểu, xếp theo khoá": {
			raw: `{"z":"chữ","a":10.50,"b":[true,null,"x"],"c":{"d":1},"e":null,"f":[]}`,
			want: []query.UnmappedKey{
				{Key: "a", Values: []string{"10.50"}},
				{Key: "b", Values: []string{"true", "x"}},
				{Key: "c", JSON: `{"d":1}`},
				{Key: "e", JSON: `null`},
				{Key: "f", JSON: `[]`},
				{Key: "z", Values: []string{"chữ"}},
			},
			ok: true,
		},
		"không phải đối tượng": {raw: `["a"]`},
		"JSON hỏng":            {raw: `{"a":`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, ok := query.UnmappedKeys(tc.raw)
			if ok != tc.ok {
				t.Fatalf("ok = %v", ok)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("UnmappedKeys (-muốn +được):\n%s", diff)
			}
		})
	}
}
