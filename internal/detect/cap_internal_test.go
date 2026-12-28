package detect

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestKeep_INV10: keep giữ trước mỗi thực thể một phần tử rồi mới lấp theo thứ tự ưu tiên. Mỗi phần tử viết là "thực thể +
// số thứ tự ưu tiên", nên chữ đầu là thực thể.
func TestKeep_INV10(t *testing.T) {
	t.Parallel()
	entity := func(s string) [32]byte { return [32]byte{s[0]} }
	tests := []struct {
		name          string
		items         string
		limit         int
		kept, dropped string
	}{
		{name: "dưới trần thì giữ hết", items: "a1 a2 b3", limit: 3, kept: "a1 a2 b3"},
		{name: "máy im ở cuối vẫn được giữ", items: "a1 a2 a3 b4", limit: 3, kept: "a1 a2 b4", dropped: "a3"},
		{name: "mỗi thực thể một trước, rồi lấp", items: "a1 a2 b3 b4 c5", limit: 4, kept: "a1 a2 b3 c5", dropped: "b4"},
		{name: "nhiều thực thể hơn trần", items: "a1 b2 c3 d4", limit: 2, kept: "a1 b2", dropped: "c3 d4"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kept, dropped := keep(strings.Fields(tc.items), tc.limit, entity)
			if got := strings.Join(kept, " "); got != tc.kept {
				t.Errorf("giữ %q, muốn %q", got, tc.kept)
			}
			if got := strings.Join(dropped, " "); got != tc.dropped {
				t.Errorf("bỏ %q, muốn %q", got, tc.dropped)
			}
		})
	}
}

// TestKeep_InBatches_INV05: cắt dần sau mỗi đợt thêm cho cùng kết quả với cắt một lần ở cuối, nên thứ tự các cửa sổ được
// đọc không đổi tập được giữ.
func TestKeep_InBatches_INV05(t *testing.T) {
	t.Parallel()
	entity := func(s string) [32]byte { return [32]byte{s[0]} }
	all := strings.Fields("c5 a1 a7 b2 d9 a3 b8 e4 a6")
	priority := func(a, b string) int { return int(a[1]) - int(b[1]) }
	for limit := 1; limit <= len(all); limit++ {
		sorted := slices.Clone(all)
		slices.SortFunc(sorted, priority)
		want, _ := keep(sorted, limit, entity)
		for batch := 1; batch <= len(all); batch++ {
			var got []string
			for chunk := range slices.Chunk(all, batch) {
				got = append(got, chunk...)
				slices.SortFunc(got, priority)
				got, _ = keep(got, limit, entity)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("trần %d, đợt %d (-một lần +từng đợt):\n%s", limit, batch, diff)
			}
		}
	}
}
