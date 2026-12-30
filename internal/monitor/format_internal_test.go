package monitor

import (
	"context"
	"slices"
	"testing"
)

// Câu báo đổi định dạng hỏi ai đang dùng trường nào: chỉ trường parser khai, không bao giờ trường ngầm class_uid (gần như
// luật nào cũng đọc nó, nên danh sách sẽ thành "mọi luật"); không trường khai nào mất thì hỏi cả core của parser.
func TestDriftText_AsksAboutDeclaredFields(t *testing.T) {
	t.Parallel()
	source := FormatSource{ID: "web", Parser: "sshd", Core: []string{"user.name", "src_endpoint.ip"}}
	for _, tc := range []struct {
		name     string
		findings Findings
		want     []string // trường đem đi hỏi
	}{
		{name: "một trường và lớp", findings: Findings{Fields: []FieldDrop{{Field: "user.name"}, {Field: classField}}}, want: []string{"user.name"}},
		{name: "chỉ mất lớp", findings: Findings{Fields: []FieldDrop{{Field: classField}}}, want: source.Core},
		{name: "chỉ dòng không hiểu", findings: Findings{Unparsed: &Share{Now: 1}}, want: source.Core},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			cfg := FormatConfig{Uses: func(_ context.Context, fields []string) (FormatUses, error) {
				asked = slices.Clone(fields)
				return FormatUses{}, nil
			}}
			cfg.driftText(t.Context(), source, tc.findings)
			if !slices.Equal(asked, tc.want) {
				t.Errorf("hỏi %v, muốn %v", asked, tc.want)
			}
		})
	}
}
