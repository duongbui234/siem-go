package query

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tệp này là nút và bộ đọc của các lệnh gom (LLD 08 mục 3.7): stats, top, rare, timechart, chart, cùng bin, lệnh trên
// từng dòng đặt sẵn ô để gom. Cách tính chúng ở aggregate.go và pivot.go.

// Gather là loại lệnh gom của một câu.
type Gather uint8

// Năm lệnh gom.
const (
	GatherStats Gather = iota
	GatherTop
	GatherRare
	GatherTimechart
	GatherChart
)

// gatherNames là tên lệnh của mỗi loại gom, theo thứ tự hằng.
var gatherNames = [...]string{"stats", "top", "rare", "timechart", "chart"}

// String trả tên lệnh.
func (g Gather) String() string { return gatherNames[g] }

// AggFn là một phép gộp.
type AggFn uint8

// Các phép gộp. AggCount là count không tham số, AggCountField là count(f), AggCountIf là count(eval(đk)).
const (
	AggCount AggFn = iota + 1
	AggCountField
	AggCountIf
	AggDistinct
	AggSum
	AggAvg
	AggMin
	AggMax
	AggFirst
	AggLast
	AggValues
	AggP50
	AggP95
	AggP99
)

// aggNames là tên viết trong câu của các phép nhận một trường; count có ba dạng nên đọc riêng.
var aggNames = map[string]AggFn{
	"dc": AggDistinct, "sum": AggSum, "avg": AggAvg, "min": AggMin, "max": AggMax, "first": AggFirst,
	"last": AggLast, "values": AggValues, "p50": AggP50, "p95": AggP95, "p99": AggP99,
}

// aggList là danh sách phép gộp cho câu gợi ý.
const aggList = "count, count(f), count(eval(cond)), dc, sum, avg, min, max, first, last, values, p50, p95, p99"

// name trả chữ viết trong câu của phép gộp.
func (fn AggFn) name() string {
	if fn <= AggCountIf {
		return "count"
	}
	for name, f := range aggNames {
		if f == fn {
			return name
		}
	}
	return "?"
}

// counting báo phép là một phép đếm sự kiện: ô không có sự kiện nào của nó là 0 chứ không thiếu.
func (fn AggFn) counting() bool { return fn <= AggCountIf }

// Agg là một phép gộp của stats, timechart hay chart, hay cột đếm của top và rare.
type Agg struct {
	Fn    AggFn
	Field Field  // trường đọc; 0 với count và count(eval(…))
	Cond  Node   // điều kiện của count(eval(…))
	As    string // tên cột kết quả
	Out   Field  // ô của cột kết quả: FieldCount với phép count đầu tiên, ô động với phép khác
}

// Stats là lệnh gom của một câu: stats, top, rare, timechart hay chart. Một câu có nhiều nhất một lệnh.
type Stats struct {
	Cmd  Gather
	Aggs []Agg // stats: mọi phép theo thứ tự viết; timechart, chart: một phép; top, rare: một count
	// By là các khoá gom theo thứ tự cột ra: stats "by …"; top, rare: [g,] f; timechart: [f]; chart: f [, g].
	By    []Field
	Limit int           // top, rare: N; timechart, chart: số đường giữ lại
	Span  time.Duration // timechart: độ rộng ô; 0 là tự chọn theo khoảng
	// SpanText là span như câu viết, để in lại.
	SpanText   string
	TimeOut    Field // timechart: ô của cột "time"
	PercentOut Field // top, rare: ô của cột "percent"
}

// SeriesField trả trường làm đường của timechart hay chart; ok = false khi lệnh không chia đường.
func (s *Stats) SeriesField() (Field, bool) {
	switch {
	case s.Cmd == GatherTimechart && len(s.By) == 1:
		return s.By[0], true
	case s.Cmd == GatherChart && len(s.By) == 2:
		return s.By[1], true
	}
	return 0, false
}

// Keys trả các trường gom thành dòng: By trừ trường làm đường.
func (s *Stats) Keys() []Field {
	if _, ok := s.SeriesField(); ok {
		return s.By[:len(s.By)-1]
	}
	return s.By
}

// PlainCount báo s đúng là "stats count() [as tên] [by …]": dạng duy nhất mà kho gom được và luật chạy được.
func (s *Stats) PlainCount() bool {
	return s.Cmd == GatherStats && len(s.Aggs) == 1 && s.Aggs[0].Fn == AggCount
}

// countName trả tên cột đếm mang ô FieldCount.
func (s *Stats) countName() string {
	for _, a := range s.Aggs {
		if a.Out == FieldCount {
			return a.As
		}
	}
	return "count"
}

// defaultSeries là số đường timechart và chart giữ khi câu không nêu limit; phần còn lại gộp vào "khác".
const defaultSeries = 12

// maxSeries là limit lớn nhất của timechart: bảng còn cột giờ và cột "khác".
const maxSeries = maxColumns - 2

// gatherCommand đọc một lệnh gom đã biết là cmd (chữ chưa đọc) vào plan.
func (p *parser) gatherCommand(plan *Plan, cmd token) error {
	if p.stats != nil {
		return errorf(cmd.pos, "only one of stats, top, rare, timechart and chart per query")
	}
	p.next()
	var s *Stats
	var err error
	switch strings.ToLower(cmd.text) {
	case "stats":
		s, err = p.statsCommand()
	case "top":
		s, err = p.topCommand(GatherTop)
	case "rare":
		s, err = p.topCommand(GatherRare)
	case "timechart":
		s, err = p.timechartCommand()
	default:
		s, err = p.chartCommand()
	}
	if err != nil {
		return err
	}
	p.stats, plan.Stats = s, s
	return nil
}

// statsCommand đọc phần sau "stats": "phép [as tên] {, phép [as tên]} [by trường, …]".
func (p *parser) statsCommand() (*Stats, error) {
	s := &Stats{Cmd: GatherStats}
	var aggs, taken []takenName
	for {
		a, at, err := p.aggregation()
		if err != nil {
			return nil, err
		}
		s.Aggs = append(s.Aggs, a)
		aggs = append(aggs, takenName{a.As, at})
		if len(s.Aggs) > maxColumns {
			return nil, errorf(at, "more than %d aggregations", maxColumns)
		}
		if !p.more() {
			break
		}
	}
	var by []column
	for more := isWord(p.peek(), "by"); more; more = p.peek().kind == tokComma {
		p.next() // "by" hay ","
		t := p.next()
		if t.kind != tokWord {
			return nil, errorf(t.pos, "expected a field after by")
		}
		f, err := p.groupField(t)
		if err != nil {
			return nil, err
		}
		if slices.Contains(s.By, f) {
			return nil, errorf(t.pos, "%s is listed twice after by", t.text)
		}
		if s.By = append(s.By, f); len(s.By) > maxBy {
			return nil, errorf(t.pos, "more than %d by fields", maxBy)
		}
		by = append(by, column{name: t.text, f: f})
		taken = append(taken, takenName{t.text, t.pos})
	}
	// Tên của by đứng trước, nên lỗi trùng chỉ vào phép gộp, chỗ sửa được bằng "as".
	if err := distinctNames(append(taken, aggs...)); err != nil {
		return nil, err
	}
	// Phép count đầu tiên dùng ô FieldCount, mà luật và where sau stats đọc; phép khác có ô riêng.
	counted := false
	for i := range s.Aggs {
		a := &s.Aggs[i]
		if a.Fn == AggCount && !counted {
			a.Out, counted = FieldCount, true
		} else {
			f, err := p.newSlot(a.As, aggs[i].pos)
			if err != nil {
				return nil, err
			}
			a.Out = f
		}
		by = append(by, column{name: a.As, f: a.Out})
	}
	// Sau stats chỉ còn các cột của bảng.
	p.keep("stats", by)
	return s, nil
}

// takenName là một tên cột kết quả và chỗ viết nó, để hai cột không trùng tên.
type takenName struct {
	name string
	pos  int
}

// distinctNames từ chối hai cột kết quả cùng tên, chỉ vào chỗ tên thứ hai.
func distinctNames(names []takenName) error {
	for i, n := range names {
		if slices.ContainsFunc(names[:i], func(m takenName) bool { return m.name == n.name }) {
			return errorf(n.pos, "column %s clashes with another column", n.name).withHint("name it with as")
		}
	}
	return nil
}

// aggregation đọc "phép [as tên]" và trả nó cùng chỗ tên (hay chỗ phép, khi tên tự đặt).
func (p *parser) aggregation() (Agg, int, error) {
	fn := p.next()
	if fn.kind != tokWord {
		return Agg{}, 0, errorf(fn.pos, "expected an aggregation").withHint(aggList)
	}
	var a Agg
	var err error
	switch name := strings.ToLower(fn.text); {
	case name == "count":
		a, err = p.countAggregation()
	case aggNames[name] != 0:
		a.Fn = aggNames[name]
		a.Field, a.As, err = p.aggField(name)
		a.As = name + "_" + a.As
	default:
		return Agg{}, 0, errorf(fn.pos, "unknown stats function %q", fn.text).withHint(aggList)
	}
	if err != nil {
		return Agg{}, 0, err
	}
	at := fn.pos
	if isWord(p.peek(), "as") {
		p.next()
		name := p.next()
		keyword := slices.ContainsFunc(keywords, func(k string) bool { return isWord(name, k) })
		if name.kind != tokWord || keyword || !columnName.MatchString(name.text) {
			return Agg{}, 0, errorf(name.pos, "not a valid column name").withHint("use lowercase letters, digits and _")
		}
		a.As, at = name.text, name.pos
	}
	return a, at, nil
}

// countAggregation đọc phần sau "count": không gì, "()", "(f)" hay "(eval(đk))".
func (p *parser) countAggregation() (Agg, error) {
	a := Agg{Fn: AggCount, As: "count"}
	if p.peek().kind != tokLParen {
		return a, nil
	}
	p.next()
	switch t := p.peek(); {
	case t.kind == tokRParen:
	case isWord(t, "eval") && p.at(1).kind == tokLParen:
		p.next()
		open := p.next()
		cond, err := p.condition(open.end)
		if err != nil {
			return a, err
		}
		a.Fn, a.Cond = AggCountIf, cond
	default:
		f, name, err := p.aggField("count(")
		if err != nil {
			return a, err
		}
		a.Fn, a.Field, a.As = AggCountField, f, "count_"+name
	}
	if t := p.next(); t.kind != tokRParen {
		return a, errorf(t.pos, "expected ) after count")
	}
	return a, nil
}

// condition đọc "đk)" của count(eval(đk)) bằng bộ đọc biểu thức, bắt đầu ở byte pos.
func (p *parser) condition(pos int) (Node, error) {
	e, err := newExprParser(p, pos)
	if err != nil {
		return nil, err
	}
	start := e.tok.pos
	x, err := e.expression()
	if err != nil {
		return nil, err
	}
	if !isCondition(x) {
		return nil, errorf(start, "count(eval(…)) takes a condition").withHint(`count(eval(status_id=2))`)
	}
	if e.tok.kind != exprRParen {
		return nil, errorf(e.tok.pos, "expected )")
	}
	p.seek(e.tok.end)
	return x, nil
}

// isCondition báo n trả "true" hay "false": phép so, AND, OR, NOT hay một hàm đúng sai.
func isCondition(n Node) bool {
	switch n := n.(type) {
	case *Cmp, *Logic, *Negation:
		return true
	case *Call:
		return n.fn.boolean
	}
	return false
}

// aggField đọc "(f)" của một phép gộp và trả ô của f cùng tên dùng làm đuôi cột: chữ thường, mọi byte khác chữ, số thành
// "_". fn là chữ phép gộp; "count(" nghĩa là ngoặc mở đã đọc và ngoặc đóng để người gọi đọc.
func (p *parser) aggField(fn string) (Field, string, error) {
	open := fn == "count("
	if !open {
		if t := p.next(); t.kind != tokLParen {
			return 0, "", errorf(t.pos, "expected ( after %s", fn).withHint(fn + "(field)")
		}
	}
	t := p.next()
	if t.kind != tokWord {
		return 0, "", errorf(t.pos, "expected a field").withHint(strings.TrimSuffix(fn, "(") + "(field)")
	}
	f, err := p.lookup(t)
	if err != nil {
		return 0, "", err
	}
	if !open {
		if c := p.next(); c.kind != tokRParen {
			return 0, "", errorf(c.pos, "expected ) after the field")
		}
	}
	return f, strings.Map(columnRune, strings.ToLower(t.text)), nil
}

// columnRune giữ chữ thường ASCII và chữ số, đổi mọi ký tự khác thành "_".
func columnRune(r rune) rune {
	if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
		return r
	}
	return '_'
}

// newSlot cấp một ô động mới cho cột name của lệnh gom.
func (p *parser) newSlot(name string, pos int) (Field, error) {
	if p.created == maxColumns {
		return 0, errorf(pos, "query creates more than %d columns", maxColumns)
	}
	p.created++
	p.extra = append(p.extra, name)
	return FieldExtra + Field(len(p.extra)-1), nil //nolint:gosec // G115: len(extra) ≤ maxExtra+maxColumns
}

// topCommand đọc "top [N] f [by g]" hay "rare …".
func (p *parser) topCommand(cmd Gather) (*Stats, error) {
	s := &Stats{Cmd: cmd, Limit: defaultHead}
	name := cmd.String()
	if t := p.peek(); t.kind == tokWord && allDigits(t.text) {
		p.next()
		n, err := strconv.Atoi(t.text)
		if err != nil || n < 1 || n > maxSortRows {
			return nil, errorf(t.pos, "%s takes a number between 1 and %d", name, maxSortRows)
		}
		s.Limit = n
	}
	t, err := p.word(name, "a field")
	if err != nil {
		return nil, err
	}
	f, err := p.groupField(t)
	if err != nil {
		return nil, err
	}
	cols := []column{{name: t.text, f: f}}
	taken := []takenName{{t.text, t.pos}}
	if isWord(p.peek(), "by") {
		p.next()
		g, err := p.word("by", "a field")
		if err != nil {
			return nil, err
		}
		gf, err := p.groupField(g)
		if err != nil {
			return nil, err
		}
		cols = append([]column{{name: g.text, f: gf}}, cols...)
		taken = append(taken, takenName{g.text, g.pos})
	}
	taken = append(taken, takenName{"count", t.pos}, takenName{"percent", t.pos})
	if err := distinctNames(taken); err != nil {
		return nil, err
	}
	for _, c := range cols {
		s.By = append(s.By, c.f)
	}
	percent, err := p.newSlot("percent", t.pos)
	if err != nil {
		return nil, err
	}
	s.Aggs, s.PercentOut = []Agg{{Fn: AggCount, As: "count", Out: FieldCount}}, percent
	p.keep(name, append(cols, column{name: "count", f: FieldCount}, column{name: "percent", f: percent}))
	return s, nil
}

// timechartCommand đọc "timechart [span=…] phép [by f] [limit=N]".
func (p *parser) timechartCommand() (*Stats, error) {
	s := &Stats{Cmd: GatherTimechart, Limit: defaultSeries}
	if v, ok, err := p.option("span"); err != nil {
		return nil, err
	} else if ok {
		d, err := timeSpan(v)
		if err != nil {
			return nil, err
		}
		s.Span, s.SpanText = d, v.text
	}
	a, at, err := p.aggregation()
	if err != nil {
		return nil, err
	}
	s.Aggs = []Agg{a}
	var series []takenName
	if isWord(p.peek(), "by") {
		p.next()
		t, err := p.word("by", "a field")
		if err != nil {
			return nil, err
		}
		f, err := p.groupField(t)
		if err != nil {
			return nil, err
		}
		s.By, series = []Field{f}, []takenName{{t.text, t.pos}}
	}
	v, limited, err := p.option("limit")
	if err != nil {
		return nil, err
	}
	if limited {
		n, err := strconv.Atoi(v.text)
		if err != nil || n < 1 || n > maxSeries {
			return nil, errorf(v.pos, "limit is a number between 1 and %d", maxSeries)
		}
		s.Limit = n
	}
	if s.TimeOut, err = p.newSlot("time", at); err != nil {
		return nil, err
	}
	cols := []column{{name: "time", f: s.TimeOut}}
	if len(series) == 0 {
		if a.As == "time" {
			return nil, errorf(at, "column time clashes with another column")
		}
		out := &s.Aggs[0]
		if out.Fn == AggCount {
			out.Out = FieldCount
		} else if out.Out, err = p.newSlot(out.As, at); err != nil {
			return nil, err
		}
		cols = append(cols, column{name: out.As, f: out.Out})
	}
	p.keep("timechart", cols)
	p.open = len(series) > 0
	return s, nil
}

// chartCommand đọc "chart phép over f [by g]".
func (p *parser) chartCommand() (*Stats, error) {
	s := &Stats{Cmd: GatherChart, Limit: defaultSeries}
	a, at, err := p.aggregation()
	if err != nil {
		return nil, err
	}
	s.Aggs = []Agg{a}
	if t := p.next(); !isWord(t, "over") {
		return nil, errorf(t.pos, "expected over after the aggregation").withHint("chart count over user.name by src_endpoint.ip")
	}
	over, err := p.word("over", "a field")
	if err != nil {
		return nil, err
	}
	f, err := p.groupField(over)
	if err != nil {
		return nil, err
	}
	s.By = []Field{f}
	cols := []column{{name: over.text, f: f}}
	if isWord(p.peek(), "by") {
		p.next()
		t, err := p.word("by", "a field")
		if err != nil {
			return nil, err
		}
		g, err := p.groupField(t)
		if err != nil {
			return nil, err
		}
		if g == f {
			return nil, errorf(t.pos, "%s is listed twice", t.text)
		}
		s.By = append(s.By, g)
		p.keep("chart", cols)
		p.open = true
		return s, nil
	}
	out := &s.Aggs[0]
	if out.As == over.text {
		return nil, errorf(at, "column %s clashes with another column", out.As).withHint("name it with as")
	}
	if out.Fn == AggCount {
		out.Out = FieldCount
	} else if out.Out, err = p.newSlot(out.As, at); err != nil {
		return nil, err
	}
	p.keep("chart", append(cols, column{name: out.As, f: out.Out}))
	return s, nil
}

// option đọc "name=giá_trị" nếu hai mẩu kế đúng là vậy.
func (p *parser) option(name string) (token, bool, error) {
	if !isWord(p.peek(), name) || p.at(1).kind != tokOp || p.at(1).text != "=" {
		return token{}, false, nil
	}
	p.next()
	p.next()
	v := p.next()
	if v.kind != tokWord {
		return v, false, errorf(v.pos, "expected a value after %s=", name)
	}
	return v, true, nil
}

// spanUnits là đơn vị của span theo thời gian.
var spanUnits = map[byte]time.Duration{'s': time.Second, 'm': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}

// timeSpan đọc span theo thời gian. Dưới một ngày là bội bất kỳ của giây, phút, giờ; từ một ngày chỉ nhận một ngày hay
// bảy ngày, vì ô được cắt theo lịch của bản cài.
func timeSpan(t token) (time.Duration, error) {
	bad := errorf(t.pos, "span is a time like 30s, 5m, 1h, 1d or 7d")
	if len(t.text) < 2 {
		return 0, bad
	}
	unit, ok := spanUnits[t.text[len(t.text)-1]]
	digits := t.text[:len(t.text)-1]
	if !ok || !allDigits(digits) {
		return 0, bad
	}
	n, err := strconv.ParseInt(digits, 10, 32)
	if err != nil || n < 1 || n > int64(7*24*time.Hour/unit) {
		return 0, bad
	}
	d := time.Duration(n) * unit
	if d >= 24*time.Hour && d != 24*time.Hour && d != 7*24*time.Hour {
		return 0, errorf(t.pos, "a span of a day or more is 1d or 7d")
	}
	return d, nil
}

// binCommand đọc "bin span=… f": thay giá trị của f bằng đầu ô chứa nó. Cột mang tên f chuyển sang ô mới.
func (p *parser) binCommand() (*Bin, error) {
	v, ok, err := p.option("span")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errorf(p.peek().pos, "bin needs span=").withHint("bin span=5m time  or  bin span=100 original_size")
	}
	t, source, err := p.readField("bin")
	if err != nil {
		return nil, err
	}
	s := &Bin{Source: source, Text: v.text}
	switch {
	case p.binned[source]:
		return nil, errorf(t.pos, "%s is already binned", t.text)
	case source == FieldTime:
		if s.Span, err = timeSpan(v); err != nil {
			return nil, err
		}
	case source.Kind() != KindNumber && source < FieldExtra:
		return nil, errorf(t.pos, "bin works on time and number fields, not %s", t.text)
	default:
		if !isNumber(v.text) || number(v.text) <= 0 {
			return nil, errorf(v.pos, "span of a number field is a positive number")
		}
		s.Width = number(v.text)
	}
	f, err := p.defineColumn(t.text, t.pos)
	if err != nil {
		return nil, err
	}
	s.Field = f
	if source == FieldTime {
		if p.binned == nil {
			p.binned = make(map[Field]bool)
		}
		p.binned[f] = true
	}
	return s, nil
}

// writeGather in lệnh gom của s; names là bảng tên đang dùng.
func writeGather(b *strings.Builder, s *Stats, names *namer) {
	b.WriteString(" | ")
	b.WriteString(s.Cmd.String())
	switch s.Cmd {
	case GatherTop, GatherRare:
		b.WriteString(" " + strconv.Itoa(s.Limit) + " " + names.name(s.By[len(s.By)-1]))
		if len(s.By) == 2 {
			b.WriteString(" by " + names.name(s.By[0]))
		}
		return
	case GatherTimechart:
		if s.Span != 0 {
			b.WriteString(" span=" + s.SpanText)
		}
	case GatherStats, GatherChart:
	}
	for i, a := range s.Aggs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte(' ')
		writeAgg(b, a, names)
	}
	switch s.Cmd {
	case GatherStats:
		writeFields(b, " by ", s.By, names)
	case GatherTimechart:
		writeFields(b, " by ", s.By, names)
		if s.Limit != defaultSeries {
			b.WriteString(" limit=" + strconv.Itoa(s.Limit))
		}
	case GatherChart:
		writeFields(b, " over ", s.By[:1], names)
		writeFields(b, " by ", s.By[1:], names)
	case GatherTop, GatherRare:
	}
}

// writeFields in "lead f1, f2…", không in gì khi fields rỗng.
func writeFields(b *strings.Builder, lead string, fields []Field, names *namer) {
	for i, f := range fields {
		if i == 0 {
			b.WriteString(lead)
		} else {
			b.WriteString(", ")
		}
		b.WriteString(names.name(f))
	}
}

// writeAgg in một phép gộp kèm "as tên".
func writeAgg(b *strings.Builder, a Agg, names *namer) {
	b.WriteString(a.Fn.name())
	switch a.Fn {
	case AggCount:
		b.WriteString("()")
	case AggCountIf:
		b.WriteString("(eval(")
		writeNode(b, a.Cond, precOr, names.name)
		b.WriteString("))")
	case AggCountField, AggDistinct, AggSum, AggAvg, AggMin, AggMax, AggFirst, AggLast, AggValues, AggP50, AggP95, AggP99:
		b.WriteString("(" + names.name(a.Field) + ")")
	}
	b.WriteString(" as " + a.As)
}
