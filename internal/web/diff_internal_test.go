package web

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// TestDiffLines: trang gắn đúng lớp CSS cho từng dấu. Phép so tự nó được thử ở internal/platform/textdiff.
func TestDiffLines(t *testing.T) {
	t.Parallel()
	got := diffLines(splitLines("a\nb\n"), splitLines("a\nc\n"))
	want := []diffLine{{" ", "same", "a"}, {"-", "del", "b"}, {"+", "add", "c"}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-muốn +nhận):\n%s", diff)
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
