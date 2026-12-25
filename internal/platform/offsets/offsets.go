// Package offsets là phép tính trên các dải offset của một partition: hợp, trừ, cắt. Đối soát, kho sự
// kiện và bản lưu cùng nói về "phần nào của partition", và cùng phải trừ những phần chồng nhau cho đúng,
// nên phép đó nằm ở một chỗ (LLD 05 mục 3.3). Hàm thuần, không I/O.
package offsets

import (
	"cmp"
	"slices"
	"strconv"
)

// Range là dải nửa mở [From, To): có From, không có To. Hai dải kề nhau vì vậy không chung offset nào,
// và độ dài là phép trừ. Khác batch.Range của sink, vốn tính cả hai đầu vì nó đi vào token khối ghi.
type Range struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// Len là số offset trong dải; dải ngược hay rỗng cho 0.
func (r Range) Len() int64 { return max(0, r.To-r.From) }

// String in dải như người đọc quen: "[18390000, 18390100)".
func (r Range) String() string {
	return "[" + strconv.FormatInt(r.From, 10) + ", " + strconv.FormatInt(r.To, 10) + ")"
}

// Set là một tập offset, giữ dưới dạng các dải tăng dần, rời nhau và không kề nhau, nên mỗi tập chỉ có
// một cách viết và cộng độ dài các dải là ra số phần tử. Chỉ tạo được qua NewSet, vì cộng độ dài của
// những dải chồng nhau là đếm một offset hai lần. Giá trị zero là tập rỗng. Không đổi sau khi tạo, nên
// dùng chung giữa nhiều goroutine được.
type Set struct{ ranges []Range }

// NewSet hợp các dải thành một tập. Chúng chồng nhau, kề nhau hay theo thứ tự nào cũng được; dải rỗng bị
// bỏ. Không sửa rs.
func NewSet(rs ...Range) Set {
	rs = slices.DeleteFunc(slices.Clone(rs), func(r Range) bool { return r.Len() == 0 })
	slices.SortFunc(rs, func(a, b Range) int { return cmp.Compare(a.From, b.From) })
	merged := rs[:0]
	for _, r := range rs {
		if n := len(merged); n > 0 && r.From <= merged[n-1].To {
			merged[n-1].To = max(merged[n-1].To, r.To)
			continue
		}
		merged = append(merged, r)
	}
	return Set{ranges: merged}
}

// Append nối offset o vào cuối rs: dài thêm dải cuối khi o đứng liền sau nó, không thì mở một dải mới. Cho
// người gom từng offset một theo thứ tự tăng: bộ nhớ theo số chỗ đứt chứ không theo số offset. Không theo
// thứ tự thì vẫn đúng sau NewSet, chỉ nhiều dải hơn. Như append, dùng kết quả thay cho rs.
func Append(rs []Range, o int64) []Range {
	if n := len(rs); n > 0 && rs[n-1].To == o {
		rs[n-1].To++
		return rs
	}
	return append(rs, Range{From: o, To: o + 1})
}

// Ranges trả các dải của tập, tăng dần, rời nhau. Không được sửa.
func (s Set) Ranges() []Range { return s.ranges }

// Len là số offset trong tập.
func (s Set) Len() int64 {
	var n int64
	for _, r := range s.ranges {
		n += r.Len()
	}
	return n
}

// Has báo offset o có trong tập không.
func (s Set) Has(o int64) bool {
	i, _ := slices.BinarySearchFunc(s.ranges, o, func(have Range, o int64) int { return cmp.Compare(have.To, o+1) })
	return i < len(s.ranges) && s.ranges[i].From <= o
}

// Split tách n offset nhỏ nhất của tập ra khỏi phần còn lại. n vượt cả tập thì rest rỗng.
func (s Set) Split(n int64) (head, rest Set) {
	for i, r := range s.ranges {
		if n >= r.Len() {
			n -= r.Len()
			continue
		}
		cut := r.From + max(n, 0)
		return s.Within(Range{From: s.ranges[0].From, To: cut}), Set{ranges: append([]Range{{From: cut, To: r.To}}, s.ranges[i+1:]...)}
	}
	return s, Set{}
}

// Bridge trả các dải phủ hết tập mà hai dải liên tiếp cách nhau hơn gap offset: những chỗ hở nhỏ hơn bị
// phủ luôn. Cho người phải trả giá cho mỗi dải, như mở một kết nối, và chịu được việc đọc thừa.
func (s Set) Bridge(gap int64) []Range {
	var out []Range
	for _, r := range s.ranges {
		if n := len(out); n > 0 && r.From-out[n-1].To <= gap {
			out[n-1].To = r.To
			continue
		}
		out = append(out, r)
	}
	return out
}

// Within trả phần của tập nằm trong r. Tìm dải đầu bằng tìm nhị phân, nên cắt một tập lớn thành nhiều
// khúc không phải đọc lại cả tập ở mỗi khúc.
func (s Set) Within(r Range) Set {
	first, _ := slices.BinarySearchFunc(s.ranges, r.From, func(have Range, from int64) int { return cmp.Compare(have.To, from+1) })
	var out []Range
	for _, have := range s.ranges[first:] {
		if have.From >= r.To {
			break
		}
		if cut := (Range{From: max(have.From, r.From), To: min(have.To, r.To)}); cut.Len() > 0 {
			out = append(out, cut)
		}
	}
	return Set{ranges: out}
}

// Minus trả những offset của s không nằm trong t. Đi hai danh sách song song một lần, vì cả hai đã xếp.
func (s Set) Minus(t Set) Set {
	var out []Range
	cut := t.ranges
	for _, r := range s.ranges {
		for len(cut) > 0 && cut[0].To <= r.From {
			cut = cut[1:]
		}
		// Một dải của t có thể phủ qua nhiều dải của s, nên chỉ bỏ nó ở vòng trên, khi đã đi hẳn qua.
		for _, c := range cut {
			if c.From >= r.To {
				break
			}
			if c.From > r.From {
				out = append(out, Range{From: r.From, To: c.From})
			}
			r.From = c.To
		}
		if r.Len() > 0 {
			out = append(out, r)
		}
	}
	return Set{ranges: out}
}
