package offsets_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// r viết gọn một dải.
func r(from, to int64) offsets.Range { return offsets.Range{From: from, To: to} }

// TestSet: hợp, trừ và cắt trên các ca biên mà đối soát gặp thật: hai dải có lý do chồng nhau vì một bản
// ghi vào topic lỗi hai lần, dải kề nhau, dải phủ hết.
func TestSet(t *testing.T) {
	a := offsets.NewSet(r(20, 30), r(0, 10), r(5, 12), r(12, 14), r(40, 40), r(9, 3))
	for _, c := range []struct {
		name string
		got  offsets.Set
		want []offsets.Range
	}{
		{"hợp dải chồng, kề, ngược thứ tự, rỗng", a, []offsets.Range{r(0, 14), r(20, 30)}},
		{"không dải nào", offsets.NewSet(), nil},
		{"trừ giữa", a.Minus(offsets.NewSet(r(3, 5))), []offsets.Range{r(0, 3), r(5, 14), r(20, 30)}},
		{"trừ phủ qua hai dải", a.Minus(offsets.NewSet(r(10, 25))), []offsets.Range{r(0, 10), r(25, 30)}},
		{"trừ hết", a.Minus(offsets.NewSet(r(-5, 99))), nil},
		{"trừ phần không có", a.Minus(offsets.NewSet(r(14, 20), r(30, 31))), []offsets.Range{r(0, 14), r(20, 30)}},
		{"cắt giữa hai dải", a.Within(r(13, 21)), []offsets.Range{r(13, 14), r(20, 21)}},
		{"cắt chỗ trống", a.Within(r(14, 20)), nil},
	} {
		if diff := cmp.Diff(c.want, c.got.Ranges(), cmp.Transformer("nil", func(rs []offsets.Range) []offsets.Range {
			return append([]offsets.Range{}, rs...)
		})); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", c.name, diff)
		}
	}
	if got := a.Len(); got != 24 {
		t.Errorf("Len = %d, muốn 24", got)
	}
	// a là [0, 14) và [20, 30): chỗ hở dài 6.
	for gap, want := range map[int64][]offsets.Range{5: {r(0, 14), r(20, 30)}, 6: {r(0, 30)}} {
		if diff := cmp.Diff(want, a.Bridge(gap)); diff != "" {
			t.Errorf("Bridge(%d) (-muốn +được):\n%s", gap, diff)
		}
	}
}

// TestAppend: số liền nhau nằm chung một dải, chỗ đứt mở dải mới, và số tới không theo thứ tự thì tập dựng
// từ nó vẫn đúng.
func TestAppend(t *testing.T) {
	var got []offsets.Range
	for _, o := range []int64{4, 5, 6, 9, 10, 2, 3} {
		got = offsets.Append(got, o)
	}
	if diff := cmp.Diff([]offsets.Range{r(4, 7), r(9, 11), r(2, 4)}, got); diff != "" {
		t.Errorf("các dải (-muốn +được):\n%s", diff)
	}
	if diff := cmp.Diff([]offsets.Range{r(2, 7), r(9, 11)}, offsets.NewSet(got...).Ranges()); diff != "" {
		t.Errorf("tập (-muốn +được):\n%s", diff)
	}
}

// FuzzSet so ba phép với cách tính ngây thơ trên từng offset: dựng tập từ byte bất kỳ rồi hỏi từng số
// một. Phép trừ sai một offset là đối soát che đúng một dòng mất.
func FuzzSet(f *testing.F) {
	f.Add([]byte{0, 10, 5, 7, 20, 3}, []byte{3, 2, 9, 12}, byte(4), byte(30))
	f.Add([]byte{}, []byte{1, 1}, byte(0), byte(0))
	f.Fuzz(func(t *testing.T, a, b []byte, from, length byte) {
		inA, setA := build(a)
		inB, setB := build(b)
		window := r(int64(from), int64(from)+int64(length))
		minus, within := has(setA.Minus(setB)), has(setA.Within(window))
		var n int64
		for o := range int64(600) {
			if inA[o] {
				n++
			}
			if want := inA[o] && !inB[o]; minus[o] != want {
				t.Fatalf("Minus: offset %d có = %v, muốn %v (%v trừ %v)", o, minus[o], want, setA, setB)
			}
			if setA.Has(o) != inA[o] {
				t.Fatalf("Has(%d) = %v, muốn %v (%v)", o, setA.Has(o), inA[o], setA)
			}
			if want := inA[o] && o >= window.From && o < window.To; within[o] != want {
				t.Fatalf("Within %v: offset %d có = %v, muốn %v (%v)", window, o, within[o], want, setA)
			}
		}
		if setA.Len() != n {
			t.Fatalf("Len = %d, muốn %d (%v)", setA.Len(), n, setA)
		}
		// Split: hai nửa ghép lại là tập cũ, nửa đầu đúng số phần tử, và mọi số của nó đứng trước nửa sau.
		head, rest := setA.Split(int64(length))
		if head.Len() != min(n, int64(length)) || !slices.Equal(offsets.NewSet(append(slices.Clone(head.Ranges()), rest.Ranges()...)...).Ranges(), setA.Ranges()) {
			t.Fatalf("Split(%d) của %v = %v và %v", length, setA, head, rest)
		}
		if h, b := head.Ranges(), rest.Ranges(); len(h) > 0 && len(b) > 0 && h[len(h)-1].To > b[0].From {
			t.Fatalf("Split(%d): nửa đầu %v lấn sang %v", length, head, rest)
		}
	})
}

// build dựng cùng một tập theo hai cách: từng offset một, và NewSet. Mỗi cặp byte là một dải (đầu, dài).
func build(b []byte) (map[int64]bool, offsets.Set) {
	in := map[int64]bool{}
	var rs []offsets.Range
	for i := 0; i+1 < len(b); i += 2 {
		x := r(int64(b[i]), int64(b[i])+int64(b[i+1]))
		rs = append(rs, x)
		for o := x.From; o < x.To; o++ {
			in[o] = true
		}
	}
	return in, offsets.NewSet(rs...)
}

// has liệt kê mọi offset của một tập, và làm map đếm hai lần nếu các dải chồng nhau.
func has(s offsets.Set) map[int64]bool {
	out := map[int64]bool{}
	for _, x := range s.Ranges() {
		for o := x.From; o < x.To; o++ {
			out[o] = true
		}
	}
	return out
}
