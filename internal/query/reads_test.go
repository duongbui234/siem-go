package query_test

import (
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestPlan_ReadsAndGrouped: Reads kể mọi trường câu đọc, Grouped chỉ kể trường stats gom và đếm; cột câu tự tạo không
// có trong cả hai.
func TestPlan_ReadsAndGrouped(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		query          string
		reads, grouped []string
	}{
		{"*", nil, nil},
		{"class_uid=3002 status_id=2", []string{"class_uid", "status_id"}, nil},
		{
			"class_uid=3002 NOT user.name=root | stats count() as lan by src_endpoint.ip | where lan >= 10",
			[]string{"class_uid", "src_endpoint.ip", "user.name"},
			[]string{"src_endpoint.ip"},
		},
		{
			"unmapped.event_code=4625 | stats dc(dst_endpoint.port) by unmapped.logon_type, user.name",
			[]string{"dst_endpoint.port", "unmapped.event_code", "unmapped.logon_type", "user.name"},
			[]string{"dst_endpoint.port", "unmapped.logon_type", "user.name"},
		},
		{
			"src_endpoint.ip=* | stats count(eval(status_id=2)) as hong by src_endpoint.ip",
			[]string{"src_endpoint.ip", "status_id"},
			[]string{"src_endpoint.ip", "status_id"},
		},
	} {
		t.Run(tt.query, func(t *testing.T) {
			t.Parallel()
			p, err := query.Compile(tt.query)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.Reads(); !slices.Equal(got, tt.reads) {
				t.Errorf("Reads = %v, muốn %v", got, tt.reads)
			}
			if got := p.Grouped(); !slices.Equal(got, tt.grouped) {
				t.Errorf("Grouped = %v, muốn %v", got, tt.grouped)
			}
		})
	}
}

// TestRow_Without: bỏ một cột hay một khoá unmapped khỏi dòng mới, dòng cũ giữ nguyên.
func TestRow_Without(t *testing.T) {
	t.Parallel()
	row := &query.Row{}
	row.Values[query.FieldUserName] = "root"
	row.Values[query.FieldUnmapped] = `{"a":"1","b":["2","3"]}`
	for _, tt := range []struct{ name, before string }{
		{"user.name", "root"}, {"unmapped.a", "1"}, {"unmapped.b", "2"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := row.Value(tt.name); got != tt.before {
				t.Fatalf("Value = %q, muốn %q", got, tt.before)
			}
			if got := row.Without(tt.name).Value(tt.name); got != "" {
				t.Errorf("sau Without còn %q", got)
			}
			if got := row.Value(tt.name); got != tt.before {
				t.Errorf("Without đổi dòng cũ: %q", got)
			}
		})
	}
	if got := row.Without("unmapped.a").Value("unmapped.b"); got != "2" {
		t.Errorf("bỏ một khoá làm mất khoá khác: %q", got)
	}
	if got := row.Without("khong-co").Value("user.name"); got != "root" {
		t.Errorf("tên lạ đổi dòng: %q", got)
	}
}

// TestKnownField: khoá requires của luật nhận trường có cột và unmapped.<khoá>.
func TestKnownField(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"user.name": true, "unmapped.x": true, "unmapped.": false, "raw": false, "unmapped_json": false, "": false,
	} {
		if got := query.KnownField(name); got != want {
			t.Errorf("KnownField(%q) = %v", name, got)
		}
	}
}
