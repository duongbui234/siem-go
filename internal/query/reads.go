package query

import (
	"encoding/json"
	"slices"
	"strings"
)

// Tệp này trả lời "câu này đọc trường nào" và cho bỏ một trường khỏi một dòng. Mẫu của luật dùng nó ở hai chỗ (LLD 11c
// mục 3.7): đòi sự kiện mà parser sinh ra mang đủ trường luật cần, và bài thử phá parser trong CI bỏ lần lượt từng
// trường rồi đòi mẫu đỏ theo (F-21).

// Reads trả tên mọi trường sự kiện mà bộ lọc, các lệnh trên từng dòng và stats của p đọc, xếp theo tên, không trùng;
// trường động giữ tên "unmapped.<khoá>". Cột do chính câu tạo ra (eval, rex, stats) không có trong đó. Hàm thuần.
func (p *Plan) Reads() []string {
	var out []string
	for _, f := range fieldsOf(p, p.statsFields()) {
		// Cột unmapped được đánh dấu thay cho từng khoá; các khoá lấy từ Extra ngay dưới.
		if f != FieldUnmapped {
			out = append(out, fields[f].name)
		}
	}
	for _, name := range p.Extra {
		if strings.HasPrefix(name, unmappedPrefix) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Grouped trả tên các trường stats gom theo hay đọc để tính (kể cả trong count(eval(…))), xếp theo tên; câu không có
// stats thì rỗng. Sự kiện thiếu
// một trường như vậy vẫn qua bộ lọc nhưng không được đếm đúng chỗ, nên mẫu "match" phải mang đủ. Hàm thuần.
func (p *Plan) Grouped() []string {
	var out []string
	for _, f := range p.statsFields() {
		switch {
		case f >= FieldExtra && int(f-FieldExtra) < len(p.Extra):
			if name := p.Extra[f-FieldExtra]; strings.HasPrefix(name, unmappedPrefix) {
				out = append(out, name)
			}
		case f > 0 && f < FieldCount:
			out = append(out, fields[f].name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// statsFields trả các trường lệnh stats của p đọc: khoá gom, trường của từng phép đếm và trường trong điều kiện của
// count(eval(…)), có thể lặp. Phép count không đọc trường nào mang Field 0.
func (p *Plan) statsFields() []Field {
	if p.Stats == nil {
		return nil
	}
	out := slices.Clone(p.Stats.By)
	for _, a := range p.Stats.Aggs {
		if a.Field != 0 {
			out = append(out, a.Field)
		}
		if a.Cond != nil {
			walkNode(a.Cond, func(n Node) {
				if ref, ok := n.(*Ref); ok {
					out = append(out, ref.Field)
				}
			})
		}
	}
	return out
}

// KnownField báo name là tên một trường sự kiện viết được trong luật: một trường có cột, hay "unmapped.<khoá>". Hàm
// thuần, cho khoá "requires" của tệp luật.
func KnownField(name string) bool {
	if key, ok := strings.CutPrefix(name, unmappedPrefix); ok {
		return key != ""
	}
	_, ok := fieldByName(name)
	return ok
}

// storeColumn trả cột của kho tên name: mọi trường của sự kiện, trừ cột đếm và đối tượng unmapped thô.
func storeColumn(name string) (Field, bool) {
	for f := FieldClassUID; f < NumFields; f++ {
		if int(f) < len(fields) && f != FieldCount && f != FieldUnmapped && fields[f].name == name {
			return f, true
		}
	}
	return 0, false
}

// Value trả chữ của trường name trên dòng r đúng như kho đưa lên (xem Row); "" khi dòng không có trường đó. Trường
// unmapped có nhiều giá trị thì trả giá trị đầu. Không đổi r, nên gọi đồng thời được.
func (r *Row) Value(name string) string {
	if strings.HasPrefix(name, unmappedPrefix) {
		if v := unmappedPick(unmappedObject(r.Values[FieldUnmapped]), []string{name})[0]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	if f, ok := storeColumn(name); ok {
		return r.Values[f]
	}
	return ""
}

// Without trả một dòng mới giống r nhưng không có trường name, như thể parser không đọc được nó. Dòng mới chỉ mang giờ
// và các cột của kho, nên dùng được ngay cho MatchRow mà không mang theo bộ nhớ đệm của r. Tên lạ thì dòng mới giống r.
// Không đổi r.
func (r *Row) Without(name string) *Row {
	out := &Row{Time: r.Time, Values: r.Values}
	if key, ok := strings.CutPrefix(name, unmappedPrefix); ok {
		obj := unmappedObject(r.Values[FieldUnmapped])
		if _, found := obj[key]; found {
			delete(obj, key)
			// Mọi giá trị là JSON vừa giải ra được, nên viết lại không thể lỗi.
			if b, err := json.Marshal(obj); err == nil {
				out.Values[FieldUnmapped] = string(b)
			}
		}
		return out
	}
	if f, ok := storeColumn(name); ok {
		out.Values[f] = ""
	}
	return out
}
