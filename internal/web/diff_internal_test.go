package web

import (
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// marks viết phép so thành một chuỗi mỗi dòng, ví dụ "- a".
func marks(lines []diffLine) []string {
	var out []string
	for _, l := range lines {
		out = append(out, l.Mark+" "+l.Text)
	}
	return out
}

// TestDiffLines: dòng giữ nguyên, bỏ và thêm đúng chỗ, giữ thứ tự của cả hai bản.
func TestDiffLines(t *testing.T) {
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
			if diff := cmp.Diff(tc.want, marks(diffLines(splitLines(tc.old), splitLines(tc.cur)))); diff != "" {
				t.Errorf("(-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestDiffLines_Huge: hai tệp nhiều dòng tới mức bảng so quá trần thì vẫn trả đủ mọi dòng, không cấp phát bảng đó.
// Không song song: nó đo số byte cấp phát của cả tiến trình.
func TestDiffLines_Huge(t *testing.T) { //nolint:paralleltest // đo bộ nhớ của tiến trình
	var old, cur strings.Builder
	for i := range 30_000 {
		old.WriteString("cu " + strconv.Itoa(i) + "\n")
		cur.WriteString("moi " + strconv.Itoa(i) + "\n")
	}
	a, b := splitLines("dau\n"+old.String()), splitLines("dau\n"+cur.String())
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got := diffLines(a, b)
	runtime.ReadMemStats(&after)
	// Bảng cho 30.000 × 30.000 dòng là 1,8 GB; không có bảng thì chỉ có danh sách kết quả.
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
		t.Errorf("cấp phát %d byte", grew)
	}
	if len(got) != 60_001 || got[0].Class != "same" || got[1].Class != "del" || got[30_001].Class != "add" {
		t.Errorf("= %d dòng, %v %v %v", len(got), got[0], got[1], got[30_001])
	}
}

// TestSpanText: khoảng thời gian viết bằng tiếng Việt, bỏ đơn vị bằng không.
func TestSpanText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"45s": "45 giây", "4m": "4 phút", "1h30m": "1 giờ 30 phút", "24h": "1 ngày", "25h0m5s": "1 ngày 1 giờ 5 giây", "0s": "0 giây",
	} {
		if got := spanText(duration(t, in)); got != want {
			t.Errorf("spanText(%s) = %q, muốn %q", in, got, want)
		}
	}
}

// duration đọc một khoảng của bài.
func duration(t *testing.T, s string) time.Duration {
	t.Helper()
	d, err := time.ParseDuration(s)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
