package siemctl

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/audit"
)

// auditCopyRows trả các dòng số from tới to như bản sao giữ chúng.
func auditCopyRows(from, to int64) (out []audit.Row) {
	for n := from; n <= to; n++ {
		out = append(out, audit.Row{Seq: n, At: time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC), Actor: "truc-1", Action: "alert.close", Object: "a", Result: audit.OK})
	}
	return out
}

// Người trực đọc đúng một câu là biết nhật ký có nguyên không, và script đọc mã thoát: mọi kiểu lệch đều là lỗi nêu số dòng.
func TestAuditComparison_Printed_T07(t *testing.T) {
	t.Parallel()
	intact := audit.Report{Rows: 1204}
	for _, tt := range []struct {
		name string
		c    audit.Comparison
		out  []string
		err  string // rỗng là không lỗi
	}{
		{
			"khớp, còn dòng chờ",
			audit.Comparison{Report: intact, First: 1, Matched: 1190, Exported: 1190},
			[]string{"1.204 dòng, chuỗi liền; bản sao ngoài khớp tới dòng 1.190, 14 dòng đang chờ xuất\n"},
			"",
		},
		{
			"chưa chép gì",
			audit.Comparison{Report: intact},
			[]string{"chưa dòng nào có ở bản sao ngoài, 1.204 dòng đang chờ xuất"},
			"",
		},
		{
			"kho đã xoá phần cũ",
			audit.Comparison{Report: intact, First: 700, Matched: 1204, Exported: 1204},
			[]string{"từ dòng 700"},
			"",
		},
		{
			"đã khai khôi phục",
			audit.Comparison{
				Report: intact, First: 1, Matched: 1204, Exported: 1204,
				Restored: []audit.Declared{{AfterSeq: 1100, By: "cli:root", Rows: auditCopyRows(1101, 1102)}},
			},
			[]string{"Đã khôi phục từ bản sao lưu (khai bởi cli:root", "lùi về dòng 1.100", "1101", "1102"},
			"",
		},
		{
			"bị viết lại",
			audit.Comparison{Report: intact, First: 1, Matched: 1100, Exported: 1204, Gone: auditCopyRows(1101, 1204)},
			[]string{"BỊ SỬA HAY BỊ XOÁ", "1101", "… và 54 dòng nữa, tới dòng 1.204"},
			"from row 1101 on",
		},
		{
			"mốc trỏ vào dòng đã mất",
			audit.Comparison{Report: intact, First: 1, Matched: 1204, Exported: 1300, Stale: true},
			[]string{"0 dòng đang chờ"},
			"row 1300",
		},
		{
			"bản sao thiếu",
			audit.Comparison{Report: intact, First: 1, Matched: 1204, Exported: 1204, Missing: []int64{7, 9}},
			[]string{"mà kho không có: 7, 9"},
			"row 7",
		},
		{
			"bản sao bị sửa",
			audit.Comparison{Report: intact, First: 1, Matched: 1204, Exported: 1204, Altered: []int64{8}},
			[]string{"đã bị sửa: 8"},
			"row 8",
		},
		{
			"bản sao không đọc được",
			audit.Comparison{Report: intact, First: 1, Matched: 1204, Exported: 1204, Broken: 3},
			[]string{"Không đọc được 3 dòng"},
			"3 rows",
		},
		{"chuỗi gãy", audit.Comparison{Report: audit.Report{Rows: 4, Broken: 5, Reason: "x"}}, nil, "broken at row 5"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out strings.Builder
			if err := printComparison(&out, tt.c); err != nil {
				t.Fatal(err)
			}
			for _, part := range tt.out {
				if !strings.Contains(out.String(), part) {
					t.Errorf("thiếu %q trong:\n%s", part, out.String())
				}
			}
			if tt.out == nil && out.Len() != 0 {
				t.Errorf("chuỗi gãy mà vẫn in: %s", out.String())
			}
			err := comparisonError(tt.c)
			if (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
				t.Errorf("lỗi = %v, muốn %q", err, tt.err)
			}
		})
	}
}
