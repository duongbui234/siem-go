package storage

import (
	"cmp"
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này dịch một lệnh gom sang một câu ClickHouse (LLD 08 mục 3.8). Câu có ba tầng:
//
//  1. trong: mỗi event_id còn một dòng, mang giá trị của bản mới nhất khớp bộ lọc, giờ đầu và giờ cuối trên mọi bản;
//  2. giữa: trả các cột đó về đúng tên như bảng events, để điều kiện và biểu thức viết như trên bảng;
//  3. ngoài: tính khoá nhóm, các phép gộp, rồi xếp và cắt.
//
// Kho chỉ trả số khi nó tính đúng như đường Go; thứ gì không chắc thì ok = false và Go gom (INV-08).

var _ query.Aggregator = (*Events)(nil)

// numberMissing là giá trị khoá của một ô bin số khi sự kiện không có trường: -inf, đứng đầu khi xếp như giá trị thiếu
// của query, và không ô thật nào bằng nó (trường số của kho không âm).
const numberMissing = "-inf"

// groupCost là số byte Go giữ cho một nhóm ngoài chữ của nó, cùng cách tính với bộ gom của query.
const groupCost = 64

// output là một giá trị đọc ra từ câu gom: chỗ Scan chép vào và cách viết nó thành chữ như đường Go viết. Dùng lại cho
// mọi dòng của một câu.
type output struct {
	dest any
	text func() string // "" là thiếu
}

// operand là một giá trị mà kho tính được cho mỗi sự kiện: một cột của bảng, hay đầu ô của một lệnh bin.
type operand struct {
	expr    string // biểu thức trên các cột của tầng giữa
	present string // điều kiện "sự kiện có giá trị này"
	read    func() output
	// numeric: sum, avg, phân vị tính được. ordered: min, max của ClickHouse xếp đúng như query.
	numeric, ordered bool
}

// measure là một hàm gộp của ClickHouse cùng chỗ đọc kết quả. Tách tên, tham số bậc và đối số để viết được cả dạng
// thẳng lẫn cặp -State, -Merge mà bảng có đường cần.
type measure struct {
	name  string // đã kèm "If" khi có điều kiện
	level string // "(0.5)" của phân vị
	args  string
	dest  any
}

// aggBuilder dựng một câu gom. Dùng cho một lần gọi.
type aggBuilder struct {
	p      query.AggPlan
	t      translator
	cols   []query.Field // cột của bảng mà tầng trong phải mang lên, theo thứ tự dùng
	direct *direct       // nil khi cả khoảng đi đường bỏ trùng
}

// aggQuery là câu đã dựng: SQL, tham số, chỗ Scan của từng cột theo thứ tự SELECT, và cách đổi một dòng thành nhóm.
type aggQuery struct {
	sql    string
	params *chquery.Params
	dest   []any
	group  func() (query.StoreGroup, int) // nhóm và số byte chữ của nó
	// invalid khác nil khi điều kiện chỉ đúng hẳn trên chữ UTF-8 đúng: sau mỗi dòng, *invalid != 0 nghĩa là có sự kiện
	// khớp mang byte hỏng và cả câu phải để Go tính.
	invalid *uint8
	// groups > 0: hơn chừng này nhóm thì câu phải để Go, vì thứ tự cắt của kho không phải của query (khoá là cột tra).
	groups int
}

// need ghi nhận một cột mà tầng giữa phải có. event_id luôn có sẵn.
func (b *aggBuilder) need(f query.Field) {
	if f != query.FieldEventID && !slices.Contains(b.cols, f) {
		b.cols = append(b.cols, f)
	}
}

// needExpr ghi nhận mọi cột của bảng mà điều kiện e đọc.
func (b *aggBuilder) needExpr(e query.Expr) {
	exprFields(e, func(f query.Field) {
		if stored(f) {
			b.need(f)
		}
	})
}

// present trả điều kiện "sự kiện có trường f", đúng như query coi một giá trị là thiếu.
func present(f query.Field) string {
	switch f.Kind() {
	case query.KindString:
		return columns[f] + " != ''"
	case query.KindIP:
		return columns[f] + " != toIPv6('::')"
	case query.KindNumber:
		if f.ZeroIsMissing() {
			return columns[f] + " != 0"
		}
	case query.KindEventID:
	}
	return "1"
}

// stored báo f là trường có cột trong bảng events.
func stored(f query.Field) bool {
	return f < query.NumFields && f != query.FieldCount && columns[f] != ""
}

// fieldColumn đọc một trường của bảng, viết thành chữ như Row.Values.
func fieldColumn(f query.Field) output {
	r := newRowReader([]query.Field{f})
	return output{dest: r.cells[0], text: func() string {
		row := r.row()
		return row.Values[f]
	}}
}

// textColumn đọc một biểu thức chữ.
func textColumn() output {
	var v string
	return output{dest: &v, text: func() string { return v }}
}

// timeColumn đọc một cột giờ.
func timeColumn() output {
	var at time.Time
	return output{dest: &at, text: func() string { return query.FormatTime(at) }}
}

// bucketExpr trả biểu thức đầu ô của cột time, là mili giây Unix. Dưới một ngày là phép làm tròn xuống, cả trước 1970.
// Từ một ngày, Go tính sẵn đầu các ô (query.AggPlan.Edges) và kho chỉ xếp sự kiện vào mốc, nên hai đường không thể lệch
// vì dữ liệu múi giờ. ok = false khi quá nhiều ô.
func (b *aggBuilder) bucketExpr(span time.Duration) (string, bool) {
	if span < 24*time.Hour {
		ms := strconv.FormatInt(span.Milliseconds(), 10)
		return "toUnixTimestamp64Milli(time) - positiveModulo(toUnixTimestamp64Milli(time), " + ms + ")", true
	}
	edges, ok := b.p.Edges(span)
	if !ok {
		return "", false
	}
	at := make([]int64, len(edges))
	for i, e := range edges {
		at[i] = e.UnixMilli()
	}
	return "roundDown(toUnixTimestamp64Milli(time), " + b.t.ints(at) + ")", true
}

// operand dịch trường hay cột f thành giá trị kho tính được; ok = false khi chỉ Go tính được.
func (b *aggBuilder) operand(f query.Field) (operand, bool) {
	switch {
	case f == query.FieldTime:
		return operand{expr: "time", present: "1", read: timeColumn, ordered: true}, true
	case f == query.FieldEventID:
		return operand{expr: "lower(hex(event_id))", present: "1", read: func() output { return fieldColumn(f) }, ordered: true}, true
	case stored(f):
		b.need(f)
		// type_uid là số mà query coi là chữ khi quá 15 chữ số, nên không cộng và không xếp bằng số của kho.
		plain := f != query.FieldTypeUID
		return operand{
			expr: selectExpr(f), present: present(f), read: func() output { return fieldColumn(f) },
			numeric: plain && f.Kind() == query.KindNumber, ordered: plain,
		}, true
	}
	if expr, ok := b.t.slots[f]; ok {
		// Cột tra là chữ, có thể lẫn số: phép cộng, min, max theo thứ tự của query để Go.
		return operand{expr: expr, present: expr + " != ''", read: textColumn}, true
	}
	// Hai bin trên cùng một cột ghi cùng một ô, nên lệnh ghi SAU CÙNG quyết định giá trị. Lệnh đó đọc ô của lệnh trước,
	// không phải cột của bảng, và bin() để nó cho Go.
	for _, x := range slices.Backward(b.p.Bins) {
		if x.Field == f {
			return b.bin(x)
		}
	}
	return operand{}, false
}

// bin dịch đầu ô của một lệnh bin. Chỉ đẩy bin đọc thẳng một cột; bin số còn đòi độ rộng nguyên, vì với độ rộng lẻ hai
// ô khác nhau của kho có thể viết thành cùng một chữ.
func (b *aggBuilder) bin(x *query.Bin) (operand, bool) {
	if x.Source == query.FieldTime {
		expr, ok := b.bucketExpr(x.Span)
		if !ok {
			return operand{}, false
		}
		return operand{expr: expr, present: "1", ordered: true, read: func() output {
			var ms int64
			return output{dest: &ms, text: func() string { return query.FormatTime(time.UnixMilli(ms)) }}
		}}, true
	}
	f := x.Source
	if !stored(f) || f == query.FieldTypeUID || f.Kind() != query.KindNumber || x.Width != math.Trunc(x.Width) || x.Width > 1e15 {
		return operand{}, false
	}
	b.need(f)
	w := b.t.num(x.Width)
	return operand{
		expr:    "if(" + present(f) + ", floor(toFloat64(" + columns[f] + ") / " + w + ") * " + w + ", " + numberMissing + ")",
		present: present(f),
		read: func() output {
			var v float64
			return output{dest: &v, text: func() string {
				if math.IsInf(v, -1) {
					return ""
				}
				return query.FormatNumber(v)
			}}
		},
		numeric: true, ordered: true,
	}, true
}

// condition dịch điều kiện của count(eval(…)); ok = false khi kho không đếm đúng hẳn như Go.
func (b *aggBuilder) condition(n query.Node) (string, bool) {
	e, ok := query.FilterOf(n)
	if !ok {
		return "", false
	}
	sql, level := b.t.condition(e)
	if level != exact || sql == "" {
		return "", false
	}
	b.needExpr(e)
	return sql, true
}

// agg dịch một phép gộp thành các hàm gộp của kho và cách viết kết quả từ những gì chúng đọc được. values là nil với
// count không tham số: số đó là số sự kiện của nhóm.
func (b *aggBuilder) agg(a query.Agg) (measures []measure, values func() []string, ok bool) {
	// one bỏ giá trị rỗng, như query coi một kết quả rỗng là thiếu.
	one := func(v string) []string {
		if v == "" {
			return nil
		}
		return []string{v}
	}
	count := func(name, args string) ([]measure, func() []string, bool) {
		var n uint64
		return []measure{{name: name, args: args, dest: &n}}, func() []string { return []string{strconv.FormatUint(n, 10)} }, true
	}
	switch a.Fn {
	case query.AggCount:
		return nil, nil, true
	case query.AggCountIf:
		cond, ok := b.condition(a.Cond)
		if !ok {
			return nil, nil, false
		}
		return count("countIf", cond)
	case query.AggCountField, query.AggDistinct, query.AggSum, query.AggAvg, query.AggMin, query.AggMax,
		query.AggFirst, query.AggLast, query.AggP50, query.AggP95, query.AggP99:
	case query.AggValues: // danh sách giữ 100 giá trị nhỏ nhất theo thứ tự của query; để Go
		return nil, nil, false
	default:
		return nil, nil, false
	}
	op, ok := b.operand(a.Field)
	if !ok {
		return nil, nil, false
	}
	// count(f) và dc: 0 là câu trả lời đúng khi không sự kiện nào có giá trị.
	if a.Fn == query.AggCountField {
		return count("countIf", op.present)
	}
	if a.Fn == query.AggDistinct {
		return count("uniqExactIf", op.expr+", "+op.present)
	}
	// Các phép còn lại thiếu khi không sự kiện nào có giá trị, mà hàm If của ClickHouse trả giá trị mặc định: đếm kèm.
	var n uint64
	counted := measure{name: "countIf", args: op.present, dest: &n}
	number := "toFloat64(" + op.expr + "), " + op.present
	if a.Fn == query.AggSum || a.Fn == query.AggAvg {
		if !op.numeric {
			return nil, nil, false
		}
		var sum float64
		return []measure{{name: "sumIf", args: number, dest: &sum}, counted}, func() []string {
			switch {
			case n == 0:
				return nil
			case a.Fn == query.AggAvg:
				return one(query.FormatNumber(sum / float64(n)))
			}
			return one(query.FormatNumber(sum))
		}, true
	}
	if level, ok := map[query.AggFn]string{query.AggP50: "(0.5)", query.AggP95: "(0.95)", query.AggP99: "(0.99)"}[a.Fn]; ok {
		if !op.numeric {
			return nil, nil, false
		}
		var v float64
		return []measure{{name: "quantileExactIf", level: level, args: number, dest: &v}, counted}, func() []string {
			if n == 0 {
				return nil
			}
			return one(query.FormatNumber(v))
		}, true
	}
	// Còn min, max, first, last.
	name, args := "minIf", op.expr+", "+op.present
	if a.Fn == query.AggMax {
		name = "maxIf"
	}
	if a.Fn == query.AggFirst || a.Fn == query.AggLast {
		// Giờ của bản mới nhất, cùng giờ thì theo event_id: đúng luật chọn của query.
		name, args = "argMinIf", op.expr+", (time, event_id), "+op.present
		if a.Fn == query.AggLast {
			name = "argMaxIf"
		}
	} else if !op.ordered {
		return nil, nil, false
	}
	v := op.read()
	return []measure{{name: name, args: args, dest: v.dest}, counted}, func() []string {
		if n == 0 {
			return nil
		}
		return one(v.text())
	}, true
}

// key là một khoá nhóm trong câu: tên trong SQL và cách đọc.
type key struct {
	alias string
	col   output
}

// newAggQuery dựng câu gom của p; ok = false khi có phần kho không tính đúng được, và Go gom cả câu. d khác nil thì
// phần khoảng đã biết là không trùng được đếm thẳng. noEvidence thì bằng chứng của mỗi nhóm chỉ còn số sự kiện (xem ForSearch).
//
// Đổi: lệnh có đường (timechart, chart) phải biết những đường nhiều sự kiện nhất trước khi gộp phần còn lại thành
// "khác". Câu gom theo từng đường và giữ trạng thái của mỗi phép (-State), xếp hạng đường bằng hàm cửa sổ, rồi gộp
// trạng thái (-Merge). Một lượt đọc bảng; cách đã loại là hỏi các đường đầu bằng câu con, đọc bảng hai lần.
func newAggQuery(p query.AggPlan, d *direct, noEvidence bool) (*aggQuery, bool) {
	b := &aggBuilder{p: p, direct: d}
	filter, level := b.t.condition(p.Filter)
	if level == wider {
		return nil, false
	}
	// Bộ lọc đã dịch trước khi có biểu thức tra: nó chạy trên từng bản, còn where sau lookup chạy sau khi mỗi sự kiện
	// còn một dòng, đúng thứ tự của Go. Cột mà lệnh lookup đọc phải lên tới tầng ngoài.
	b.t.lookups(p.Lookups)
	for _, l := range p.Lookups {
		if l.Seen != nil {
			for _, f := range l.Seen.Kind.Fields() {
				b.need(f)
			}
			continue
		}
		if stored(l.Source) {
			b.need(l.Source)
		}
	}
	var conditions []string // where sau lookup, ở tầng ngoài
	for _, w := range p.Where {
		cond, x := b.t.condition(w)
		if x == wider || cond == "" {
			return nil, false
		}
		level = min(level, x)
		b.needExpr(w)
		conditions = append(conditions, cond)
	}
	s := p.Stats
	q := &aggQuery{params: &b.t.params}

	var keys []key
	var selected strings.Builder // "expr AS tên, …" của khoá, kết bằng dấu phẩy
	add := func(alias, expr string, col output) {
		selected.WriteString(expr + " AS " + alias + ", ")
		keys = append(keys, key{alias, col})
	}
	var bucket int64
	timechart := s.Cmd == query.GatherTimechart
	if timechart {
		expr, ok := b.bucketExpr(p.Span)
		if !ok {
			return nil, false
		}
		add("b", expr, output{dest: &bucket})
	}
	// lookupKey: có khoá là cột tra. Kho xếp chữ theo byte còn query xếp số trước, theo giá trị, nên không để kho cắt
	// bớt nhóm theo khoá đó.
	lookupKey := false
	var where string // top, rare chỉ tính sự kiện có trường chính
	for i, f := range s.Keys() {
		if _, ok := b.t.slots[f]; ok {
			lookupKey = true
		}
		op, ok := b.operand(f)
		if !ok {
			return nil, false
		}
		add("k"+strconv.Itoa(i), op.expr, op.read())
		if (s.Cmd == query.GatherTop || s.Cmd == query.GatherRare) && i == len(s.Keys())-1 {
			where = op.present
		}
	}
	seriesField, pivot := s.SeriesField()
	var series output
	var seriesExpr string
	if pivot {
		op, ok := b.operand(seriesField)
		// Đường được chọn theo số rồi theo giá trị; với cột tra thì thứ tự giá trị của kho khác của query.
		if _, fromLookup := b.t.slots[seriesField]; !ok || fromLookup {
			return nil, false
		}
		series, seriesExpr = op.read(), op.expr
	}

	measures := make([][]measure, len(s.Aggs))
	values := make([]func() []string, len(s.Aggs))
	for i, a := range s.Aggs {
		var ok bool
		if measures[i], values[i], ok = b.agg(a); !ok {
			return nil, false
		}
	}

	var (
		events      uint64
		sources     []string
		first, last time.Time
		other       uint8
		total       uint64
	)
	// Bằng chứng của nhóm: chỉ cảnh báo đọc, nên câu tìm không thu. Tập nguồn là một tập băm cho mỗi nhóm, phần đắt nhất
	// của câu gom nhiều nhóm.
	var all []measure
	if !noEvidence {
		all = []measure{
			{name: "groupUniqArray", args: "source_id", dest: &sources},
			{name: "min", args: "t0", dest: &first},
			{name: "max", args: "t1", dest: &last},
		}
	}
	for _, m := range measures {
		all = append(all, m...)
	}

	// Danh sách khoá, không kèm đường.
	aliases := make([]string, len(keys))
	for i, k := range keys {
		aliases[i] = k.alias
		q.dest = append(q.dest, k.col.dest)
	}
	list := strings.Join(aliases, ", ")
	comma := func(s string) string {
		if s == "" {
			return ""
		}
		return s + ", "
	}

	from := b.source(filter, level == exactUTF8)
	if where != "" {
		conditions = append(conditions, where)
	}
	if len(conditions) > 0 {
		from += " WHERE " + strings.Join(conditions, " AND ")
	}

	var sql strings.Builder
	groupBy := list
	invalid := new(uint8)
	if pivot {
		sql.WriteString("SELECT " + comma(list) + "sv, other, sum(n)")
		groupBy = comma(list) + "sv, other"
		q.dest = append(q.dest, series.dest, &other, &events)
	} else {
		sql.WriteString("SELECT " + selected.String() + "count() AS n")
		q.dest = append(q.dest, &events)
	}
	for i, m := range all {
		if pivot {
			sql.WriteString(", " + m.name + "Merge" + m.level + "(m" + strconv.Itoa(i) + ")")
		} else {
			sql.WriteString(", " + m.name + m.level + "(" + m.args + ")")
		}
		q.dest = append(q.dest, m.dest)
	}
	top := s.Cmd == query.GatherTop || s.Cmd == query.GatherRare
	if top {
		// Tổng theo nhóm "by" tính trước khi LIMIT BY bỏ các dòng ngoài N đầu.
		partition := ""
		if len(s.Keys()) == 2 {
			partition = "PARTITION BY k0"
		}
		sql.WriteString(", sum(count()) OVER (" + partition + ")")
		q.dest = append(q.dest, &total)
	}
	if level == exactUTF8 {
		// Hàm cửa sổ chạy trước LIMIT, nên dòng nào ra cũng mang cờ của mọi nhóm.
		column := "bad"
		if pivot {
			column = "gb"
		}
		sql.WriteString(", max(max(" + column + ")) OVER ()")
		q.dest = append(q.dest, invalid)
		q.invalid = invalid
	}
	if pivot {
		var states strings.Builder
		for i, m := range all {
			states.WriteString(", " + m.name + "State" + m.level + "(" + m.args + ") AS m" + strconv.Itoa(i))
		}
		if level == exactUTF8 {
			states.WriteString(", max(bad) AS gb")
		}
		grouped := "SELECT " + selected.String() + seriesExpr + " AS s, count() AS n" + states.String() +
			" FROM " + from + " GROUP BY " + comma(list) + "s"
		// Hạng của đường: nhiều sự kiện trước, bằng nhau thì theo giá trị, đúng thứ tự query chọn đường.
		ranked := "SELECT *, dense_rank() OVER (ORDER BY st DESC, s) AS r FROM (SELECT *, sum(n) OVER (PARTITION BY s) AS st FROM (" +
			grouped + "))"
		limit := strconv.Itoa(s.Limit)
		sql.WriteString(" FROM (SELECT *, if(r <= " + limit + ", s, defaultValueOfArgumentType(s)) AS sv, r > " + limit +
			" AS other FROM (" + ranked + "))")
	} else {
		sql.WriteString(" FROM " + from)
	}
	if groupBy != "" {
		sql.WriteString(" GROUP BY " + groupBy)
	}

	// Thứ tự quyết định LIMIT giữ nhóm nào, nên phải là thứ tự query cắt: top, rare theo số trong từng nhóm "by"; còn lại
	// theo khoá, hay nhóm lớn trước cho luật (ADR-0036).
	limit := p.MaxGroups + 1
	switch {
	case top && lookupKey:
		// Kho trả mọi nhóm, Go chọn N đầu: nhóm bằng số được xếp theo thứ tự của query.
		sql.WriteString(" ORDER BY " + groupBy)
	case top:
		order := "n DESC"
		if s.Cmd == query.GatherRare {
			order = "n ASC"
		}
		if len(aliases) == 2 {
			sql.WriteString(" ORDER BY k0, " + order + ", k1 LIMIT " + strconv.Itoa(s.Limit) + " BY k0")
		} else {
			sql.WriteString(" ORDER BY " + order + ", k0")
			limit = min(limit, s.Limit)
		}
	case groupBy != "":
		order := groupBy
		if p.Largest && !pivot {
			order = "n DESC, " + groupBy
		}
		sql.WriteString(" ORDER BY " + order)
	}
	sql.WriteString(" LIMIT {max:UInt64} SETTINGS max_result_rows = 0")
	if d != nil {
		sql.WriteString(sharedSnapshot)
	}
	b.t.params.Uint("max", uint64(limit)) //nolint:gosec // G115: query kiểm trần nhóm và limit dương
	q.sql = sql.String()
	if lookupKey {
		q.groups = p.MaxGroups
	}

	q.group = func() (query.StoreGroup, int) {
		g := query.StoreGroup{
			By:       make([]string, len(s.Keys())),
			Evidence: query.Evidence{Events: events, Sources: slices.Clone(sources), First: first.UTC(), Last: last.UTC()},
			Values:   make([][]string, len(s.Aggs)),
			Other:    other != 0,
			Total:    total,
		}
		own := keys
		if timechart {
			g.Bucket, own = time.UnixMilli(bucket).UTC(), keys[1:]
		}
		size := groupCost
		for i, k := range own {
			g.By[i] = k.col.text()
			size += len(g.By[i])
		}
		if pivot && !g.Other {
			g.Series = series.text()
			size += len(g.Series)
		}
		for i, v := range values {
			if v != nil {
				g.Values[i] = v()
				for _, x := range g.Values[i] {
					size += len(x)
				}
			}
		}
		return g, size
	}
	return q, true
}

// source viết hai tầng trong của câu: bảng đã lọc, mỗi sự kiện một dòng, trả về với tên cột của bảng events, cùng t0,
// t1 là giờ đầu và giờ cuối trên mọi bản. checkUTF8 thêm cột bad = 1 khi một bản khớp mang chữ có byte hỏng trong các
// cột của bảng.
//
// Có phần đếm thẳng thì nguồn là hợp của hai phần không giao nhau về sự kiện: phần phải bỏ trùng gom theo event_id, và
// phần đã biết là không trùng đọc thẳng từng dòng.
func (b *aggBuilder) source(filter string, checkUTF8 bool) string {
	var picked, renamed, plain strings.Builder
	picked.WriteString("source_id")
	renamed.WriteString("event_id, t0, t1, t1 AS time, p.1 AS source_id")
	plain.WriteString("event_id, time AS t0, time AS t1, time, source_id")
	n := 2
	for _, f := range b.cols {
		if f == query.FieldSourceID {
			continue
		}
		picked.WriteString(", " + columns[f])
		renamed.WriteString(", p." + strconv.Itoa(n) + " AS " + columns[f])
		plain.WriteString(", " + columns[f])
		n++
	}
	// Giờ nhận là mốc mà hai cột first_seen được tính theo. Nó không phải trường của câu nên không nằm trong b.cols; mọi
	// bản của một sự kiện mang cùng giờ nhận.
	if len(b.t.seen) > 0 {
		picked.WriteString(", received_at")
		renamed.WriteString(", p." + strconv.Itoa(n) + " AS received_at")
		plain.WriteString(", received_at")
	}
	// Bản được chọn là bản có giờ mới nhất. Hai bản cùng giờ thì ClickHouse chọn bản bất kỳ, khác câu danh sách (xem
	// newestFirst): thêm ingest_time vào khoá của argMax tốn thêm khoảng 65 MiB cho mỗi 3,6 triệu dòng, đẩy câu gom cả
	// ngày qua ngưỡng tràn đĩa và chậm thêm 1,7 s (đo ngày 28/12/2026, TD-55). Hai bản chỉ khác nội dung khi log được
	// gửi lại đúng lúc nâng parser.
	group := "SELECT event_id, min(time) AS t0, max(time) AS t1, argMax(tuple(" + picked.String() + "), time) AS p"
	if checkUTF8 {
		var valid []string
		for _, f := range b.t.utf8 {
			valid = append(valid, "isValidUTF8("+columns[f]+")")
		}
		bad := "NOT (" + strings.Join(valid, " AND ") + ")"
		group += ", max(" + bad + ") AS bad"
		renamed.WriteString(", bad")
		plain.WriteString(", " + bad + " AS bad")
	}
	where := " FROM events WHERE " + timeFrom("from") + " AND " + timeBefore("to")
	b.t.params.Time("from", b.p.Range.From)
	b.t.params.Time("to", b.p.Range.To)
	if s := b.t.sources(b.p.Sources); s != "" {
		where += " AND " + s
	}
	where += b.t.ingestBefore(b.p.IngestBefore)
	if filter != "" {
		where += " AND " + filter
	}
	var inner string
	if b.direct == nil {
		inner = "(SELECT " + renamed.String() + " FROM (" + group + where + " GROUP BY event_id))"
	} else {
		direct := b.direct.condition(&b.t)
		inner = "(SELECT " + renamed.String() + " FROM (" + group + where + " AND NOT " + direct + " GROUP BY event_id)" +
			" UNION ALL SELECT " + plain.String() + where + " AND " + direct + ")"
	}
	if len(b.t.seen) == 0 {
		return inner
	}
	// Phần nối của first_seen đứng sau bước bỏ trùng: mỗi sự kiện đã còn một dòng, và khoá của nó lấy theo bản được chọn.
	// Câu con đứng trước JOIN phải có tên.
	return inner + " AS seen_events" + b.t.seenJoins(strings.TrimPrefix(where, " FROM events"))
}

// Aggregate cài query.Aggregator: ClickHouse gom ngay tại chỗ, chỉ các nhóm đi qua mạng. Trả tối đa MaxGroups+1 nhóm.
// Lỗi phân loại như Scan; khoá và giá trị quá MaxBytes là *query.LimitError; không bao giờ trả bảng dở. Chặn tới khi
// máy chủ trả lời, hết hạn, hay ctx bị huỷ; gọi đồng thời được.
func (e *Events) Aggregate(ctx context.Context, p query.AggPlan) ([]query.StoreGroup, bool, error) {
	// Dựng thử trước: câu mà kho không nhận thì khỏi xét bản trùng.
	q, ok := newAggQuery(p, nil, e.noEvidence)
	if !ok {
		return nil, false, nil
	}
	fast, err := e.directPart(ctx, p.Range)
	if err != nil {
		return nil, false, err
	}
	if fast != nil {
		q, _ = newAggQuery(p, fast, e.noEvidence)
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	rows, err := e.client.Query(ctx, q.sql, q.params)
	if err != nil {
		cancel()
		if len(p.Lookups) > 0 && chquery.MissingDictionary(err) {
			return nil, false, nil // kho chưa có bản của bảng: Go gom, tra bằng bản đã gắn
		}
		return nil, false, readError(err)
	}
	defer func() {
		cancel()
		_ = rows.Close()
	}()
	var out []query.StoreGroup
	held := 0
	for rows.Next() {
		if err := rows.Scan(q.dest...); err != nil {
			return nil, false, readError(err)
		}
		if q.invalid != nil && *q.invalid != 0 {
			return nil, false, nil
		}
		g, size := q.group()
		if held += size; p.MaxBytes > 0 && held > p.MaxBytes {
			return nil, false, &query.LimitError{Limit: query.LimitMemory}
		}
		out = append(out, g)
	}
	// Câu bị huỷ giữa chừng mà dừng êm thì bảng thiếu nhóm; ctx.Err chặn nốt đường đó.
	if err := cmp.Or(rows.Err(), ctx.Err()); err != nil {
		if len(p.Lookups) > 0 && len(out) == 0 && chquery.MissingDictionary(err) {
			return nil, false, nil
		}
		return nil, false, readError(err)
	}
	if q.groups > 0 && len(out) > q.groups {
		return nil, false, nil
	}
	return out, true, nil
}
