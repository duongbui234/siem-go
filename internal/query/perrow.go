package query

import "slices"

// Chạy một câu trên từng dòng một, cho luật tức thời (LLD 12 mục 3.5): matcher thử mỗi sự kiện qua mọi luật bằng chính
// hàm match và eval mà câu tìm dùng, nên "khớp lúc tới" và "khớp trong kho" không lệch được (INV-08).

// PerRow báo câu chỉ có bộ lọc, "where", "eval" và "lookup": kết quả của một dòng chỉ phụ thuộc dòng đó (và bảng tra đã
// gắn), nên chạy được trên từng sự kiện lúc nó tới. stats, sort, head, dedup… cần nhiều dòng nên không phải, và
// inputlookup không đọc sự kiện nào.
func (p *Plan) PerRow() bool {
	if p.Input != nil || p.Stats != nil || p.Having != nil || len(p.Post) > 0 {
		return false
	}
	for _, s := range p.Pre {
		switch s.(type) {
		case *Eval, *Where, *Lookup:
		default:
			return false
		}
	}
	return true
}

// MatchRow báo dòng r có qua bộ lọc và các lệnh trên từng dòng của p không. p phải là PerRow, và đã Bind khi nó đọc bảng
// tra: câu chưa gắn không khớp dòng nào. r do người gọi dựng đúng
// như kho đưa lên (Time và Values, xem Row); gọi lần lượt cho nhiều câu trên cùng một dòng được, vì câu này chỉ ghi đè
// các cột động của r, không sửa Values. Không dùng một r ở hai goroutine cùng lúc.
//
// Dòng nhớ bản hạ A–Z của các cột và đối tượng unmapped đã giải, nên nhiều câu trên một dòng chỉ trả hai việc đó một
// lần; đổi lại, đổi r.Values giữa hai lần gọi là sai: dựng dòng mới. Câu có eval hay đọc unmapped cấp một mảng cột
// động cho mỗi lần gọi.
func (p *Plan) MatchRow(r *Row) bool {
	if p.unbound {
		return false
	}
	p.prepare(r)
	return match(p.Filter, r) && keeps(p.Pre, r, nil)
}

// prepare đặt lại các cột động của r cho câu p: cột của câu trước trên cùng dòng bị bỏ, trường "unmapped.*" của p được
// điền từ đối tượng unmapped.
func (p *Plan) prepare(r *Row) {
	r.extra = nil
	if r.fold == nil {
		r.fold = &foldCache{}
	}
	if len(p.Extra) > 0 {
		if !r.objRead {
			r.obj, r.objRead = unmappedObject(r.Values[FieldUnmapped]), true
		}
		r.extra = unmappedPick(r.obj, p.Extra)
	}
}

// Hit là dòng của một bảng tra mà một sự kiện đã khớp: thứ cảnh báo chép lại khi bảng có thể đổi sau đó (ADR-0056).
type Hit struct {
	Table   string
	Columns []string // tên cột của bản đã tra, cột khoá đứng đầu
	Cells   []string // mọi ô của dòng khớp, theo Columns
}

// Hits chạy lại các lệnh trên từng dòng của p trên r và trả dòng khớp của mỗi lệnh lookup đọc một bảng trong tables,
// theo thứ tự lệnh, không lặp cùng một dòng. Một lệnh không khớp dòng nào thì không góp gì. Người gọi chỉ gọi khi
// MatchRow(r) vừa hay đã trả true; chạy lại thay vì nhớ trong MatchRow để đường khớp, chạy trên mọi sự kiện, không cấp
// thêm gì cho thứ chỉ cần khi có tín hiệu. Cùng quy tắc dùng r như MatchRow.
func (p *Plan) Hits(r *Row, tables []string) []Hit {
	if p.unbound {
		return nil
	}
	p.prepare(r)
	var out []Hit
	keeps(p.Pre, r, func(l *Lookup) {
		if !slices.Contains(tables, l.Table) {
			return
		}
		cells := l.find(r)
		if cells == nil || slices.ContainsFunc(out, func(h Hit) bool { return h.Table == l.Table && h.Cells[0] == cells[0] }) {
			return
		}
		out = append(out, Hit{Table: l.Table, Columns: l.data.Columns(), Cells: cells})
	})
	return out
}

// keeps chạy các lệnh trên từng dòng stages lên r theo thứ tự viết: eval và lookup điền cột động, where loại dòng. false
// khi một where loại r. looked khác nil được gọi ở mỗi lệnh lookup, trước khi lệnh điền cột. Chỉ nhận stages của một câu
// PerRow.
func keeps(stages []Stage, r *Row, looked func(*Lookup)) bool {
	for _, s := range stages {
		switch s := s.(type) {
		case *Eval:
			for _, a := range s.Assigns {
				r.set(a.Field, r.environment().eval(a.Value, r))
			}
		case *Lookup:
			if looked != nil {
				looked(s)
			}
			s.apply(r)
		case *Where:
			if !match(s.Cond, r) {
				return false
			}
		}
	}
	return true
}

// Classes trả các lớp OCSF mà một sự kiện khớp p phải thuộc, đọc từ điều kiện class_uid=… hay class_uid IN (…) nối bằng
// AND ở tầng ngoài cùng của bộ lọc. ok = false khi câu không giới hạn lớp như vậy, tức lớp nào cũng có thể khớp; khi đó
// matcher thử luật trên mọi sự kiện. ok = true với danh sách rỗng là hai điều kiện lớp trái nhau: không gì khớp được.
//
// Chỉ đọc tầng ngoài cùng là cố ý: bỏ sót một cách giới hạn chỉ làm chậm, còn đoán sai thì mất phát hiện.
func (p *Plan) Classes() (classes []uint32, ok bool) {
	terms := []Expr{p.Filter}
	if and, is := p.Filter.(*And); is {
		terms = and.Args
	}
	for _, e := range terms {
		var values []Value
		switch n := e.(type) {
		case *Compare:
			if n.Field != FieldClassUID || n.Op != OpEq {
				continue
			}
			values = []Value{n.Value}
		case *In:
			if n.Field != FieldClassUID {
				continue
			}
			values = n.Values
		default:
			continue
		}
		var these []uint32
		for _, v := range values {
			// Hằng không phải số nguyên 32 bit không bằng class_uid nào.
			if v.IsNumber && v.Number >= 0 && v.Number <= 1<<32-1 && v.Number == float64(uint32(v.Number)) {
				these = append(these, uint32(v.Number))
			}
		}
		if !ok {
			classes, ok = these, true
			continue
		}
		var both []uint32
		for _, c := range classes {
			if slices.Contains(these, c) {
				both = append(both, c)
			}
		}
		classes = both
	}
	return classes, ok
}
