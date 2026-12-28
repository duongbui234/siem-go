package query

import (
	"cmp"
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"iter"
	"net/netip"
	"slices"
	"strings"
)

// Tệp này chạy các lệnh trên từng dòng: mỗi lệnh là một bước nhận dãy dòng của bước trước và trả dãy dòng cho bước sau.
// Bước không cần cả tập (eval, where, rex, head, dedup) đưa dòng đi ngay; sort và tail giữ dòng lại tới hết dãy, và bị
// chặn cả theo số dòng lẫn theo byte (INV-10).

// buffer là trạng thái chung của các bước giữ dòng trong một lần chạy.
type buffer struct {
	budget   int  // byte mà một bước giữ dòng được dùng
	sortCut  bool // một sort không nêu N đã bỏ bớt dòng ở trần
	bytesCut bool // một bước đã bỏ bớt dòng vì quá budget
	// perEvent: dãy vào của sort còn nhiều bản của một sự kiện; sort giữ bản đứng đầu bảng.
	perEvent bool
	// sort ghi lại sort đầu tiên đã giữ bao nhiêu dòng, để câu danh sách biết đã đọc đủ chưa; nil khi không có sort.
	sort *sortState
}

// sortState là kết quả của sort đầu tiên trong một lần chạy.
type sortState struct {
	held   int
	shrunk bool // sức chứa bị co vì trần byte
}

// bufferFactor là số lần ListBytes mà sort hay tail được giữ: dòng đang giữ mang cả những trường không in ra.
const bufferFactor = 4

// chain nối stages sau dãy in. Dòng phải có đủ ô extra cho mọi trường động của câu.
func chain(in iter.Seq[*Row], stages []Stage, b *buffer) iter.Seq[*Row] {
	for _, s := range stages {
		switch s := s.(type) {
		case *Eval:
			in = each(in, func(r *Row) bool {
				for _, a := range s.Assigns {
					r.set(a.Field, r.environment().eval(a.Value, r))
				}
				return true
			})
		case *Where:
			in = each(in, func(r *Row) bool { return match(s.Cond, r) })
		case *Rex:
			in = each(in, func(r *Row) bool {
				s.extract(r)
				return true
			})
		case *Head:
			in = head(in, s.N)
		case *Tail:
			in = tail(in, s.N, b)
		case *Sort:
			in = sorted(in, s, b)
		case *Dedup:
			in = dedup(in, s.By)
		case *Bin:
			in = each(in, func(r *Row) bool {
				s.apply(r)
				return true
			})
		case *Project, *Rename: // chỉ đổi cột của bảng, đã xong lúc biên dịch
		}
	}
	return in
}

// each đưa mỗi dòng qua step, bỏ dòng mà step trả false.
func each(in iter.Seq[*Row], step func(*Row) bool) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		for r := range in {
			if step(r) && !yield(r) {
				return
			}
		}
	}
}

// extract ghi các nhóm của mẫu vào cột của dòng. Mọi cột đều được ghi, kể cả khi không khớp: ô có thể còn giá trị cũ
// của một cột đã bỏ.
func (x *Rex) extract(r *Row) {
	v := r.text(x.Source)
	var lower string
	if x.Source == FieldRawData {
		lower = r.rawLower()
	} else {
		lower = lowerASCII(v)
	}
	at := x.re.FindStringSubmatchIndex(lower) // hạ chữ ASCII giữ nguyên vị trí byte, nên cắt được từ v
	for _, c := range x.Columns {
		value := ""
		if v != "" && at != nil && at[2*c.Group] >= 0 {
			value = v[at[2*c.Group]:at[2*c.Group+1]]
		}
		r.set(c.Field, value)
	}
}

// head đưa n dòng đầu rồi dừng, nên bước trước (và việc đọc kho) dừng theo.
func head(in iter.Seq[*Row], n int) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		left := n
		for r := range in {
			if !yield(r) {
				return
			}
			if left--; left == 0 {
				return
			}
		}
	}
}

// size là số byte chữ một dòng đang giữ, đủ để chặn bộ nhớ của sort và tail.
func (r *Row) size() int {
	n := 0
	for _, v := range r.Values {
		n += len(v)
	}
	for _, list := range r.extra {
		for _, v := range list {
			n += len(v)
		}
	}
	for _, v := range r.pivot {
		n += len(v)
	}
	return n
}

// tail giữ n dòng cuối, rồi đưa ra theo thứ tự cũ. Quá budget thì bỏ dòng cũ nhất, nên phần còn lại vẫn là đuôi thật.
func tail(in iter.Seq[*Row], n int, b *buffer) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		var kept []*Row
		size := 0
		for r := range in {
			kept = append(kept, r)
			size += r.size()
			for len(kept) > n || size > b.budget && len(kept) > 1 {
				if len(kept) <= n {
					b.bytesCut = true
				}
				size -= kept[0].size()
				kept[0], kept = nil, kept[1:]
			}
		}
		for _, r := range kept {
			if !yield(r) {
				return
			}
		}
	}
}

// sortKey là giá trị một khoá của một dòng đã đổi sang dạng so được, tính một lần cho mỗi dòng.
type sortKey struct {
	class uint8 // keyNumber < keyText < keyMissing, ở cả hai chiều
	num   float64
	a, b  string // chữ: bản đã hạ A–Z, rồi chữ gốc; IP: 16 byte
}

// Ba loại khoá: số đứng trước chữ, thiếu đứng cuối.
const (
	keyNumber = iota
	keyText
	keyMissing
)

// keyOf đọc khoá f của dòng r. Giờ so theo giờ thật, địa chỉ của trường IP theo 16 byte (IPv4 ở dạng bọc IPv6, như cột
// của kho), giá trị có dạng số theo giá trị, còn lại theo chữ đã hạ A–Z rồi theo byte.
func keyOf(f Field, r *Row) sortKey {
	if f == FieldTime {
		return sortKey{class: keyNumber, num: float64(r.Time.UnixMicro())}
	}
	v := r.text(f)
	switch {
	case v == "":
		return sortKey{class: keyMissing}
	case f.Kind() == KindIP:
		if addr, err := netip.ParseAddr(v); err == nil {
			b := addr.As16()
			return sortKey{class: keyText, a: string(b[:])}
		}
	case isNumber(v):
		return sortKey{class: keyNumber, num: number(v)}
	}
	return sortKey{class: keyText, a: lowerASCII(v), b: v}
}

// compareRows xếp hai dòng theo keys; bằng hết thì theo thứ tự mặc định (seq), nên chạy lại ra cùng bảng.
func compareRows(keys []SortKey, x, y *Row) int {
	return cmp.Or(compareKeys(keys, x, y), cmp.Compare(x.seq, y.seq))
}

// compareKeys so hai dòng chỉ theo keys, đã tính sẵn trong Row.keys; 0 khi bằng hết.
func compareKeys(keys []SortKey, x, y *Row) int {
	for i, k := range keys {
		a, b := x.keys[i], y.keys[i]
		if a.class != b.class {
			return cmp.Compare(a.class, b.class)
		}
		c := cmp.Or(cmp.Compare(a.num, b.num), strings.Compare(a.a, b.a), strings.Compare(a.b, b.b))
		if c != 0 {
			if k.Desc {
				return -c
			}
			return c
		}
	}
	return 0
}

// worstFirst là heap giữ các dòng đầu bảng: gốc là dòng xếp cuối trong số đang giữ, để một dòng mới chỉ phải so với nó.
type worstFirst struct {
	rows []*Row
	keys []SortKey
	// at là chỗ trong rows của mỗi event_id đang giữ; nil khi dãy vào đã không còn bản trùng.
	at map[string]int
}

// Len, Less, Swap, Push và Pop làm worstFirst thành heap.Interface.
func (h *worstFirst) Len() int { return len(h.rows) }

// Less đảo chiều: phần tử "nhỏ nhất" của heap là dòng xếp cuối.
func (h *worstFirst) Less(i, j int) bool { return compareRows(h.keys, h.rows[i], h.rows[j]) > 0 }

// Swap đổi chỗ hai dòng.
func (h *worstFirst) Swap(i, j int) {
	h.rows[i], h.rows[j] = h.rows[j], h.rows[i]
	h.moved(i)
	h.moved(j)
}

// moved ghi lại chỗ mới của dòng ở i.
func (h *worstFirst) moved(i int) {
	if h.at != nil {
		h.at[h.rows[i].Values[FieldEventID]] = i
	}
}

// Push thêm một *Row; chỉ heap.Push gọi.
func (h *worstFirst) Push(x any) {
	h.rows = append(h.rows, x.(*Row)) //nolint:forcetypeassert // chỉ sorted đẩy vào, và chỉ đẩy *Row
	h.moved(len(h.rows) - 1)
}

// Pop lấy dòng cuối mảng; chỉ heap.Pop gọi.
func (h *worstFirst) Pop() any {
	last := h.rows[len(h.rows)-1]
	h.rows[len(h.rows)-1] = nil
	h.rows = h.rows[:len(h.rows)-1]
	if h.at != nil {
		delete(h.at, last.Values[FieldEventID])
	}
	return last
}

// replace thay dòng ở i bằng r rồi sắp lại heap, trả số byte tăng thêm.
func (h *worstFirst) replace(i int, r *Row) int {
	old := h.rows[i]
	if h.at != nil {
		delete(h.at, old.Values[FieldEventID])
	}
	h.rows[i] = r
	h.moved(i)
	heap.Fix(h, i)
	return r.size() - old.size()
}

// sorted đọc hết dãy, giữ s.N dòng đầu bảng bằng heap rồi đưa ra theo thứ tự. Bộ nhớ theo s.N chứ không theo số dòng
// đọc. Quá budget thì sức chứa co lại: những dòng còn giữ vẫn đúng là đầu bảng.
//
// Cờ chỉ bật khi bước sau lấy hết những dòng đang giữ mà sort đã bỏ bớt: "sort -x | head 3" dừng ở dòng thứ ba, và ba
// dòng đó đúng tuyệt đối, nên không có gì "chưa đủ".
func sorted(in iter.Seq[*Row], s *Sort, b *buffer) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		h := &worstFirst{keys: s.Keys}
		if b.perEvent {
			h.at = make(map[string]int)
		}
		capacity, size, seen, shrunk := s.N, 0, 0, false
		for r := range in {
			r.keys = make([]sortKey, len(s.Keys))
			for i, k := range s.Keys {
				r.keys[i] = keyOf(k.Field, r)
			}
			// Bản khác của một sự kiện đang giữ: chỉ thay khi bản này đứng trước. Bản của một sự kiện đã bị loại thì so với
			// gốc như dòng mới, và gốc chỉ có tốt lên, nên heap vẫn giữ đúng các sự kiện đầu bảng.
			if i, held := h.at[r.Values[FieldEventID]]; held {
				if compareRows(s.Keys, r, h.rows[i]) < 0 {
					size += h.replace(i, r)
				}
			} else {
				seen++
				switch {
				case h.Len() < capacity:
					heap.Push(h, r)
					size += r.size()
				case compareRows(s.Keys, r, h.rows[0]) < 0:
					size += h.replace(0, r)
				}
			}
			for size > b.budget && h.Len() > 1 {
				size -= heap.Pop(h).(*Row).size() //nolint:forcetypeassert // Pop trả đúng loại đã Push
				capacity, shrunk = h.Len(), true
			}
		}
		if b.sort == nil {
			b.sort = &sortState{held: h.Len(), shrunk: shrunk}
		}
		slices.SortFunc(h.rows, func(x, y *Row) int { return compareRows(s.Keys, x, y) })
		for _, r := range h.rows {
			if !yield(r) {
				return
			}
		}
		b.bytesCut = b.bytesCut || shrunk
		b.sortCut = b.sortCut || !s.Explicit && seen > s.N
	}
}

// dedup đưa dòng đầu của mỗi bộ giá trị của by. Bộ giá trị được giữ bằng mã băm SHA-256, nên bộ nhớ không theo độ dài
// giá trị (một raw_data dài 64 KiB cũng chỉ tốn 32 byte).
func dedup(in iter.Seq[*Row], by []Field) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		seen := make(map[[sha256.Size]byte]struct{})
		var key []byte
		for r := range in {
			key = key[:0]
			for _, f := range by {
				v := r.text(f)
				// Độ dài đứng trước mỗi giá trị, để "a","bc" khác "ab","c".
				key = append(binary.AppendUvarint(key, uint64(len(v))), v...)
			}
			sum := sha256.Sum256(key)
			if _, dup := seen[sum]; dup {
				continue
			}
			seen[sum] = struct{}{}
			if !yield(r) {
				return
			}
		}
	}
}

// reordering báo câu có lệnh phụ thuộc thứ tự dòng: khi đó phải đọc mới trước, mỗi sự kiện một lần, dù sau đó đem gom.
func reordering(stages []Stage) bool {
	return slices.ContainsFunc(stages, func(s Stage) bool {
		switch s.(type) {
		case *Sort, *Head, *Tail, *Dedup:
			return true
		}
		return false
	})
}
