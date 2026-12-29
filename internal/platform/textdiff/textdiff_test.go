package textdiff_test

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/textdiff"
)

// marks viết phép so thành một chuỗi mỗi dòng, ví dụ "- a".
func marks(lines []textdiff.Line) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Mark+" "+l.Text)
	}
	return out
}

// TestLines: dòng giữ nguyên, bỏ và thêm đúng chỗ, giữ thứ tự của cả hai bản.
func TestLines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, old, cur string
		want           []string
	}{
		{"giống hệt", "a\nb\n", "a\nb\n", []string{"  a", "  b"}},
		{"đổi một dòng giữa", "a\nb\nc\n", "a\nB\nc\n", []string{"  a", "- b", "+ B", "  c"}},
		{"thêm cuối", "a\n", "a\nb\n", []string{"  a", "+ b"}},
		{"bỏ đầu", "a\nb\n", "b\n", []string{"- a", "  b"}},
		{"hai chỗ, giữa có dòng chung", "v1\nx\nq\nz\n", "v2\nx\nQ\nz\n", []string{"- v1", "+ v2", "  x", "- q", "+ Q", "  z"}},
		{"dời một dòng", "a\nb\nc\n", "b\nc\na\n", []string{"- a", "  b", "  c", "+ a"}},
		{"bản cũ rỗng", "", "a\n", []string{"+ a"}},
		{"xuống dòng Windows không tính là khác", "a\r\nb", "a\nb\n", []string{"  a", "  b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tc.want, marks(textdiff.Lines(textdiff.Split(tc.old), textdiff.Split(tc.cur)))); diff != "" {
				t.Errorf("(-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestLines_Huge: hai tệp nhiều dòng tới mức bảng so quá trần thì vẫn trả đủ mọi dòng, không cấp phát bảng đó. Không
// song song: nó đo số byte cấp phát của cả tiến trình.
func TestLines_Huge(t *testing.T) { //nolint:paralleltest // đo bộ nhớ của tiến trình
	var old, cur strings.Builder
	for i := range 30_000 {
		old.WriteString("cu " + strconv.Itoa(i) + "\n")
		cur.WriteString("moi " + strconv.Itoa(i) + "\n")
	}
	a, b := textdiff.Split("dau\n"+old.String()), textdiff.Split("dau\n"+cur.String())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := textdiff.Lines(a, b)
	runtime.ReadMemStats(&after)
	// Bảng cho 30.000 × 30.000 dòng là 1,8 GB; không có bảng thì chỉ có danh sách kết quả.
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
		t.Errorf("cấp phát %d byte", grew)
	}
	if len(got) != 60_001 || got[0].Mark != textdiff.Same || got[1].Mark != textdiff.Removed || got[30_001].Mark != textdiff.Added {
		t.Errorf("= %d dòng, %v %v %v", len(got), got[0], got[1], got[30_001])
	}
}
