// Package query là ngôn ngữ truy vấn của siem-go: cú pháp, kiểm trường, cây câu và bộ tính bằng Go
// (LLD 04 mục 3.1, ADR-0017, ADR-0039). Đây là nơi duy nhất định nghĩa một câu nghĩa là gì: kho chỉ
// được trả thừa dòng, không được trả thiếu, và Go lọc lại bằng đúng gói này (INV-08). Vì vậy gói
// không có I/O và không biết ClickHouse; storage import query, không bao giờ ngược lại.
package query

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Các trần của một câu (LLD 04 mục 5). Là hằng trong mã, chưa phải cấu hình: mỗi núm vặn là một tổ
// hợp phải test. Chạm trần nào cũng là lỗi biên dịch, trước khi đụng tới kho (INV-10, T-08).
const (
	maxLength   = 8 << 10 // số byte của câu
	maxDepth    = 64      // độ sâu của cây, và số "(" với NOT lồng nhau khi đọc
	maxNodes    = 256     // số nút của cây: phép so, NOT, AND, OR
	maxCommands = 25      // số lệnh đứng sau "|"
	maxBy       = 4       // số trường sau "by"
	maxExtra    = 100     // số trường động (unmapped.<khoá>) khác nhau
	maxColumns  = 50      // số cột câu tạo ra (eval)
)

// Plan là một câu đã kiểm. Bên ngoài chỉ đọc nó, không sửa: cùng một Plan được dùng lại cho nhiều
// lần chạy của một luật, kể cả đồng thời.
//
// Câu chạy theo thứ tự Filter, Pre, Stats, Having, Post. "where" đứng ngay sau bộ lọc được gộp vào Filter, ngay sau
// stats được gộp vào Having, vì hai cách viết cùng nghĩa và một dạng duy nhất thì bộ tính lẫn bộ dịch sang kho chỉ có
// một ca. Chỉ "where" đứng sau một lệnh tạo cột mới là một Stage riêng.
type Plan struct {
	Filter Expr    // nil: mọi sự kiện
	Pre    []Stage // lệnh trên từng dòng trước stats
	Stats  *Stats  // nil: câu trả danh sách sự kiện
	Having Expr    // nil: không lọc sau stats. Chỉ có trường của Stats.By và cột đếm
	Post   []Stage // lệnh trên từng dòng sau stats và Having
	// Extra là tên các trường động câu dùng ("unmapped.*" và cột do câu tạo); Field FieldExtra+i là Extra[i].
	Extra []string
	// Earliest, Latest là mốc viết trong câu; nil là câu không nêu, dùng khoảng của người gọi (Range).
	Earliest, Latest *Bound
	Warnings         []string // câu chạy được nhưng người viết nên biết, tiếng Anh
	// Input khác nil: dòng của câu là dòng của một bảng tra chứ không phải sự kiện, Filter luôn nil.
	Input *TableInput
	// cols là các cột do câu tạo (không có stats), hay mọi cột của bảng (có stats).
	cols  []column
	clock clock
	// unbound: câu đọc bảng tra mà chưa Bind, nên không chạy được.
	unbound bool
	// ingestBefore khác zero: câu chỉ đọc sự kiện kho nhận trước giờ này (IngestedBefore).
	ingestBefore time.Time
}

// clock là giờ và múi giờ mà now(), hour(), weekday() và strftime() dùng. Zero: now() thiếu, múi giờ UTC.
type clock struct {
	now  time.Time
	zone *time.Location
}

// At trả bản sao của p chạy với giờ now (cho now()) và múi giờ zone (ADR-0048); zone nil là UTC. Trả bản sao vì một
// Plan được dùng chung giữa nhiều lần chạy, mỗi lần một giờ khác.
func (p *Plan) At(now time.Time, zone *time.Location) *Plan {
	out := *p
	out.clock = clock{now: now, zone: zone}
	return &out
}

// ListsEvents báo mỗi dòng của kết quả là một sự kiện và cột "time", nếu còn, là giờ thật của nó: câu không gom và
// không bin giờ. Trang web chỉ gắn liên kết tới sự kiện khi vậy, vì liên kết đọc kho theo đúng giờ đó.
func (p *Plan) ListsEvents() bool {
	return p.Input == nil && p.Stats == nil && !slices.ContainsFunc(p.Pre, func(s Stage) bool {
		b, ok := s.(*Bin)
		return ok && b.Source == FieldTime
	})
}

// Range trả khoảng câu phải chạy: mốc trong câu đè lên mốc của r, tính từ now. Người gọi Run phải đưa
// khoảng này; Run không biết "now".
func (p *Plan) Range(r TimeRange, now time.Time) TimeRange {
	if p.Earliest != nil {
		r.From = p.Earliest.Resolve(now)
	}
	if p.Latest != nil {
		r.To = p.Latest.Resolve(now)
	}
	return r
}

// SyntaxError là lý do một câu bị từ chối. Mọi lỗi của Compile đều là kiểu này, vì người gọi (siemctl,
// bộ đọc tệp luật) cần vị trí để chỉ đúng chỗ.
type SyntaxError struct {
	Pos  int    // vị trí byte trong câu, đếm từ 0; bằng len(câu) khi thiếu ở cuối
	Msg  string // sai gì, tiếng Anh
	Hint string // viết thế nào cho đúng; rỗng khi không có gợi ý
}

// Error ghép vị trí, lỗi và gợi ý thành một dòng.
func (e *SyntaxError) Error() string {
	if e.Hint == "" {
		return fmt.Sprintf("at byte %d: %s", e.Pos, e.Msg)
	}
	return fmt.Sprintf("at byte %d: %s (%s)", e.Pos, e.Msg, e.Hint)
}

// Compile phân tích src và kiểm mọi trường, mọi hằng, mọi trần. Câu dễ hiểu nhầm (AND viết rõ cạnh
// OR không ngoặc) cũng bị từ chối chứ không đoán hộ. Lỗi trả về luôn là *SyntaxError. Không I/O,
// gọi được đồng thời.
func Compile(src string) (*Plan, error) { return compile(src, nil) }

// compile là thân chung của Compile và CompileWith; vars nil là không có biến.
func compile(src string, vars *variables) (*Plan, error) {
	if len(src) > maxLength {
		return nil, &SyntaxError{Pos: maxLength, Msg: fmt.Sprintf("query is longer than %d bytes", maxLength)}
	}
	p := &parser{src: src, vars: vars}
	plan, err := p.query()
	switch {
	case p.lexErr != nil:
		return nil, p.lexErr // bộ phân tích chỉ thấy câu kết thúc sớm ở chỗ đó
	case err != nil:
		return nil, err
	}
	// Đếm trên cây đã gộp, không đếm lúc đọc: cây in ra rồi đọc lại phải qua đúng những trần này.
	nodes, depth := plan.measure()
	if depth > maxDepth {
		return nil, &SyntaxError{Msg: fmt.Sprintf("query nests deeper than %d levels", maxDepth)}
	}
	if nodes > maxNodes {
		return nil, &SyntaxError{Msg: fmt.Sprintf("query has more than %d nodes", maxNodes)}
	}
	return plan, nil
}

// String in câu ở dạng chuẩn: AND viết bằng dấu cách, ngoặc chỉ còn ở chỗ cây cần (và quanh OR nằm
// trong AND, để người đọc không phải nhớ độ ưu tiên). Biên dịch lại chuỗi này ra đúng cây này.
func (p *Plan) String() string {
	var b strings.Builder
	names := &namer{stats: p.Stats, extra: p.Extra}
	name := names.name
	for _, kv := range []struct {
		name  string
		bound *Bound
	}{{"earliest", p.Earliest}, {"latest", p.Latest}} {
		if kv.bound != nil {
			b.WriteString(kv.name)
			b.WriteByte('=')
			b.WriteString(kv.bound.Text) // mốc đã đọc được thì chỉ gồm byte của một chữ trần
			b.WriteByte(' ')
		}
	}
	// Lời gọi hàm chỉ đọc được sau "where", nên bộ lọc có nó được in thành "* | where …", đọc lại ra đúng bộ lọc đó.
	hasTest := false
	walkExpr(p.Filter, func(e Expr) {
		if _, ok := e.(*Test); ok {
			hasTest = true
		}
	})
	switch {
	case p.Input != nil:
		b.WriteString("| inputlookup " + p.Input.Table)
	case p.Filter == nil:
		b.WriteByte('*')
	case hasTest:
		b.WriteString("* | where ")
		writeExpr(&b, p.Filter, parentNone, name)
	default:
		writeExpr(&b, p.Filter, parentNone, name)
	}
	writeStages(&b, p.Pre, names)
	if p.Stats != nil {
		writeGather(&b, p.Stats, names)
	}
	if p.Having != nil {
		b.WriteString(" | where ")
		writeExpr(&b, p.Having, parentNone, name)
	}
	writeStages(&b, p.Post, names)
	return b.String()
}

// measure trả số nút của mọi cây trong câu và độ sâu của cây sâu nhất.
func (p *Plan) measure() (nodes, depth int) {
	add := func(n, d int) {
		nodes += n
		depth = max(depth, d)
	}
	for _, e := range []Expr{p.Filter, p.Having} {
		if e != nil {
			add(measure(e))
		}
	}
	if p.Stats != nil {
		for _, a := range p.Stats.Aggs {
			if a.Cond != nil {
				add(measureNode(a.Cond))
			}
		}
	}
	for _, s := range slices.Concat(p.Pre, p.Post) {
		switch s := s.(type) {
		case *Eval:
			for _, a := range s.Assigns {
				add(measureNode(a.Value))
			}
		case *Where:
			add(measure(s.Cond))
		}
	}
	return nodes, depth
}

// fieldName là tên trường như viết trong câu: cột đếm mang tên câu đặt, trường động mang tên đã gặp.
func fieldName(f Field, stats *Stats, extra []string) string {
	switch {
	case f == FieldTime:
		return "time"
	case f == FieldCount && stats != nil:
		return stats.countName()
	case f >= FieldExtra && int(f-FieldExtra) < len(extra):
		return extra[f-FieldExtra]
	}
	return f.String()
}
