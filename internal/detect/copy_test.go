package detect_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
)

// TestCopyOf: bản sao đổi đúng bốn giá trị và giữ mọi byte khác, kể cả chú thích và dấu nháy. Mã người viết tự đặt thì
// giữ; mã dài được cắt để còn hợp lệ; tệp không sửa tại chỗ được thì là lỗi của tệp.
func TestCopyOf(t *testing.T) {
	t.Parallel()
	const file = "# đầu tệp\nid: goc\nversion: 7   # số\nname: \"Dò mật khẩu\"\nmode: alert\n"
	long := strings.Repeat("a", 64)
	tests := []struct {
		name, source, original, want string
	}{
		{
			"đổi bốn giá trị", file, "goc",
			"# đầu tệp\nid: goc-ban-sao\nversion: 1   # số\nname: \"Dò mật khẩu (bản sao)\"\nmode: record\n",
		},
		{
			"mã tự đặt được giữ", strings.Replace(file, "id: goc", "id: cua-toi", 1), "goc",
			"# đầu tệp\nid: cua-toi\nversion: 1   # số\nname: \"Dò mật khẩu (bản sao)\"\nmode: record\n",
		},
		{
			"tên đã có đuôi", "id: a\nversion: 1\nname: A (bản sao)\nmode: draft\n", "a",
			"id: a-ban-sao\nversion: 1\nname: A (bản sao)\nmode: record\n",
		},
		{
			"mã dài", "id: " + long + "\nversion: 1\nname: A\nmode: alert\n", long,
			"id: " + long[:56] + "-ban-sao\nversion: 1\nname: A (bản sao)\nmode: record\n",
		},
		{"thiếu name", "id: a\nversion: 1\nmode: alert\n", "a", ""},
		{"mode là khối chữ", "id: a\nversion: 1\nname: A\nmode: |\n  alert\n", "a", ""},
		{"không phải YAML", "id: [\n", "a", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := detect.CopyOf(tt.source, tt.original, detect.ModeRecord)
			var invalid *detect.InvalidError
			switch {
			case tt.want == "" && !errors.As(err, &invalid):
				t.Errorf("CopyOf = %q, %v; muốn *InvalidError", got, err)
			case tt.want != "" && (err != nil || got != tt.want):
				t.Errorf("CopyOf = %v\n%q\nmuốn\n%q", err, got, tt.want)
			}
		})
	}
}

// TestShipped: luật nhúng trong binary đọc được. Mẫu của chúng là dòng thô, chạy ở rulesample
// (TestRules_RawSamples_F21) vì gói này không biết normalizer.
func TestShipped(t *testing.T) {
	t.Parallel()
	shipped, err := detect.Shipped(content.Rules, "rules")
	if err != nil || len(shipped) != 16 {
		t.Fatalf("Shipped = %d luật, %v", len(shipped), err)
	}
	for id, source := range shipped {
		if _, err := detect.Parse(id+".yaml", []byte(source)); err != nil {
			t.Errorf("luật đi kèm không đọc được: %v", err)
		}
	}
	if _, err := detect.Shipped(content.Rules, "khong-co"); err == nil {
		t.Error("thư mục không có phải là lỗi")
	}
}
