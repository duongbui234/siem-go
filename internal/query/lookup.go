package query

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Tệp này là hai lệnh đọc bảng tra, "lookup" và "inputlookup" (LLD 12 mục 3.10.4). Gói này không biết bảng nằm ở đâu:
// người chạy câu đưa vào một Tables, nên query không import internal/lookup và vẫn thuần.
//
// Một câu có bảng tra đi qua hai bước. Compile không cần biết bảng: nó kiểm cú pháp và ghi lại cột câu gọi tên. Bind gắn
// câu vào một bản của từng bảng: kiểm bảng và cột có thật, thêm cột để in, và từ đó câu chạy được. Câu chưa gắn không
// chạy, và không dòng nào khớp nó: thiếu cột mà vẫn chạy thì một điều kiện kiểu "không có trong bảng miễn trừ" sẽ đúng
// với mọi sự kiện.

const (
	// MaxLookups là số lệnh lookup của một câu (INV-10): mỗi lệnh là một lần tra trên mỗi dòng.
	MaxLookups = 4
	// maxSlots là số ô động một câu dùng được: Field là một byte, và FieldExtra ô đầu thuộc về trường sự kiện.
	maxSlots = 256 - int(FieldExtra)
)

// tableName là dạng của tên bảng và tên cột bảng tra. Cùng dạng với lookup.ValidName: viết lại ở đây vì query không
// import gói nào của repo, và TestTableName_MatchesLookup giữ cho hai bên khớp.
var tableName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// ValidTableName báo s viết được làm tên bảng tra trong một câu. Hàm thuần.
func ValidTableName(s string) bool { return tableName.MatchString(s) }

// Tables là nơi Bind lấy bảng tra. Một Tables phải cho cùng một bản của mỗi bảng trong suốt lần Bind.
type Tables interface {
	// Table trả bản đang dùng của bảng name; ok = false khi không có bảng đó.
	Table(name string) (table LookupTable, ok bool)
}

// LookupTable là một bản của một bảng tra: không đổi sau khi tạo, nhiều goroutine đọc cùng lúc được.
type LookupTable interface {
	// Version là số bản, 0 với bảng đi kèm chưa được nạp.
	Version() int64
	// Columns là tên cột, cột khoá đứng đầu.
	Columns() []string
	// Find trả mọi ô của dòng khớp value theo loại của bảng (dải IP hẹp nhất, tên miền không phân biệt hoa thường…).
	Find(value string) (cells []string, ok bool)
	// Len là số dòng.
	Len() int
	// Row trả mọi ô của dòng thứ i, từ 0 tới Len()-1.
	Row(i int) []string
	// Form nói giá trị của sự kiện được đưa về dạng nào trước khi so với khoá, để kho viết đúng như Find làm.
	Form() KeyForm
	// Dictionary là tên bản này trong kho sự kiện, "" khi bản không có dòng nào. Kho dùng nó để tra ngay trong câu.
	Dictionary() string
}

// KeyForm là cách Find đưa một giá trị về dạng khoá của bảng.
type KeyForm uint8

// Ba dạng khoá. Giá trị 0 không dạng nào, để một LookupTable quên khai không được đẩy xuống kho.
const (
	// KeyIP: giá trị là địa chỉ, khớp dải hẹp nhất chứa nó.
	KeyIP KeyForm = iota + 1
	// KeyDomain: hạ A–Z và bỏ một dấu chấm cuối.
	KeyDomain
	// KeyFold: hạ A–Z.
	KeyFold
)

// StoreLookup là một lệnh lookup đã gắn, ở dạng kho dịch được thành câu của nó.
type StoreLookup struct {
	Source     Field
	Form       KeyForm
	Dictionary string         // "": bản không có dòng nào, mọi cột đều thiếu
	Columns    []LookupColumn // cột câu dùng: tên trong bảng và ô của nó trên dòng
	// Seen khác nil là lệnh đọc một bảng first_seen_*: ba trường trên không có nghĩa, Columns là known rồi age, và kho phải
	// tự tính chúng từ bảng first_seen. Chỉ có trong AggPlan; ScanPlan chở chúng ở ScanPlan.Seen.
	Seen *SeenLookup
}

// TableUse là bản của một bảng mà một câu đã gắn: thứ ghi cạnh kết quả và tín hiệu để biết chúng tính bằng bản nào.
type TableUse struct {
	Table   string `json:"table"`
	Version int64  `json:"version"`
}

// errUnbound là chạy một câu có bảng tra mà chưa Bind.
var errUnbound = errors.New("query: the lookup tables of this query are not bound")

// TableRef là phần chung của hai lệnh: bảng nào, câu gọi những cột nào, và sau Bind là bản nào. Không sửa sau khi
// Compile hay Bind trả về. Xuất ra để so sánh cây câu thấy được phần xuất của nó; ngoài gói chỉ đọc.
type TableRef struct {
	Table string
	// Cols là các cột của bảng mà câu dùng, theo thứ tự gọi tên lần đầu; sau Bind gồm cả cột chỉ để in.
	Cols []LookupColumn
	pos  int // chỗ của tên bảng trong câu, cho lỗi của Bind
	// show: bảng kết quả còn mở khi câu hết, nên Bind in mọi cột chưa bị bỏ (hidden).
	show   bool
	hidden []string
	data   LookupTable // nil trước Bind
	index  []int       // index[i] là số cột của Cols[i] trong data
}

// LookupColumn là một cột của bảng tra trong câu.
type LookupColumn struct {
	Name  string // tên cột trong bảng
	Field Field  // ô của nó trên dòng
}

// Lookup là lệnh trên từng dòng "lookup <bảng> <Source> as <As>": giá trị của Source được tra trong bảng, và các ô của
// dòng khớp thành cột "<As>.<cột>". Không khớp thì các cột đó thiếu.
type Lookup struct {
	TableRef
	Source Field
	As     string
	// Seen khác 0 là lệnh đọc một bảng first_seen_* (ADR-0061): bảng không có bản để Bind, Source là trường đầu trong
	// Seen.Fields(), Cols là đúng hai cột known rồi age, và giá trị do kho điền lúc đọc; trên dòng, lệnh không làm gì.
	Seen SeenKind
	// stub là bản sao của StubSeen: lệnh tự điền cột seen thay cho kho.
	stub bool
}

// TableInput là "| inputlookup <bảng>" đứng đầu câu: mỗi dòng của bảng là một dòng của câu, cột mang đúng tên cột bảng.
type TableInput struct{ TableRef }

// stage đánh dấu *Lookup là một Stage; không làm gì.
func (*Lookup) stage() {}

// lookupCommand đọc "<bảng> <trường> as <tên>" sau chữ "lookup" và nhớ tên, để các lệnh sau gọi được "<tên>.<cột>".
func (p *parser) lookupCommand() (*Lookup, error) {
	t, err := p.tableWord("lookup")
	if err != nil {
		return nil, err
	}
	if len(p.lookups) == MaxLookups {
		return nil, errorf(t.pos, "a query takes at most %d lookup commands", MaxLookups)
	}
	if strings.HasPrefix(t.text, SeenPrefix) {
		return p.seenCommand(t)
	}
	src, f, err := p.readField("lookup " + t.text)
	if err != nil {
		return nil, err
	}
	if f == FieldTime {
		return nil, errorf(src.pos, "lookup cannot match on time")
	}
	name, err := p.asName("lookup " + t.text + " " + src.text)
	if err != nil {
		return nil, err
	}
	s := &Lookup{Table: t.text, pos: t.pos, Source: f, As: name.text}
	p.lookups = append(p.lookups, s)
	return s, nil
}

// asName đọc "as <tên>" đứng cuối lệnh lookup và kiểm tên đó dùng được làm đầu các cột. before là phần lệnh đã đọc, để
// câu lỗi gợi ý cách viết đủ.
func (p *parser) asName(before string) (token, error) {
	if as := p.next(); !isWord(as, "as") {
		return as, errorf(as.pos, "expected as").withHint(before + " as name")
	}
	name, err := p.word("as", "a name for the columns")
	if err != nil {
		return name, err
	}
	return name, p.namespace(name)
}

// seenCommand đọc phần sau tên một bảng first_seen_*: đúng các trường mà loại đó đòi, rồi "as <tên>". Hai cột
// "<tên>.known" và "<tên>.age" được tạo ngay ở đây, không chờ Bind như bảng tra: bảng này không có bản, và cột của nó cố
// định. t là tên bảng đã đọc.
func (p *parser) seenCommand(t token) (*Lookup, error) {
	kind, ok := seenKindOf(t.text)
	if !ok {
		var names []string
		for _, k := range SeenKinds() {
			names = append(names, k.SeenTableName())
		}
		return nil, errorf(t.pos, "unknown first-seen table %q", t.text).withHint("the first-seen tables are " + strings.Join(names, ", "))
	}
	if p.stats != nil {
		return nil, errorf(t.pos, "lookup %s must come before %s", t.text, p.closedBy).withHint("move it in front of the grouping command")
	}
	want := kind.Fields()
	names := make([]string, len(want))
	for i, f := range want {
		names[i] = f.String()
	}
	example := "lookup " + t.text + " " + strings.Join(names, ", ")
	for i, f := range want {
		if i > 0 && !p.more() {
			return nil, errorf(p.peek().pos, "lookup %s needs %s", t.text, strings.Join(names, " and ")).withHint(example + " as name")
		}
		src, got, err := p.readField("lookup " + t.text)
		if err != nil {
			return nil, err
		}
		if got != f {
			return nil, errorf(src.pos, "lookup %s reads %s, not %s", t.text, f, src.text).withHint(example + " as name")
		}
	}
	name, err := p.asName(example)
	if err != nil {
		return nil, err
	}
	s := &Lookup{Table: t.text, pos: t.pos, Source: want[0], As: name.text, Seen: kind}
	for _, col := range []string{seenKnownColumn, seenAgeColumn} {
		f, err := p.defineColumn(name.text+"."+col, name.pos)
		if err != nil {
			return nil, err
		}
		s.Cols = append(s.Cols, LookupColumn{Name: col, Field: f})
	}
	p.lookups = append(p.lookups, s)
	return s, nil
}

// tableWord đọc tên bảng đứng sau lệnh cmd và kiểm dạng của nó.
func (p *parser) tableWord(cmd string) (token, error) {
	t, err := p.word(cmd, "a table name")
	if err != nil {
		return t, err
	}
	if !ValidTableName(t.text) {
		return t, errorf(t.pos, "not a lookup table name").withHint("use lowercase letters, digits and _; siemctl lookup list shows the tables")
	}
	return t, nil
}

// namespace kiểm tên sau "as" của lookup: nó là đầu của các cột "<tên>.<cột>", nên không được trùng tên nào đang có,
// kể cả phần đầu của một trường sự kiện ("user" sẽ làm "user.name" mang hai nghĩa).
func (p *parser) namespace(name token) error {
	if err := assignable(name.text, name.pos); err != nil {
		return err
	}
	prefix := name.text + "."
	if prefix == unmappedPrefix || slices.ContainsFunc(Fields(), func(f Field) bool { return strings.HasPrefix(f.String(), prefix) }) {
		return errorf(name.pos, "%s is the start of event field names", name.text).withHint("use another name")
	}
	if p.columnIndex(name.text) >= 0 || slices.ContainsFunc(p.lookups, func(l *Lookup) bool { return l.As == name.text }) {
		return errorf(name.pos, "%s is already used", name.text).withHint("use another name")
	}
	return nil
}

// inputCommand đọc tên bảng sau "| inputlookup" và đổi bộ phân tích sang chế độ đọc bảng: không trường sự kiện nào, mọi
// tên chưa biết là một cột của bảng.
func (p *parser) inputCommand(plan *Plan) error {
	t, err := p.tableWord("inputlookup")
	if err != nil {
		return err
	}
	if strings.HasPrefix(t.text, SeenPrefix) {
		return errorf(t.pos, "%s is not a table that inputlookup can read", t.text).
			withHint("ask about events: " + t.text + " is used with lookup")
	}
	plan.Input = &TableInput{TableRef{Table: t.text, pos: t.pos}}
	p.input, p.cols = plan.Input, nil
	return nil
}

// tableColumn trả ô của t khi t là một cột của bảng tra chưa gọi lần nào: "<tên>.<cột>" của một lookup còn mở, hay, ở
// câu inputlookup chưa cắt bảng, một tên trần. ok = false khi t không phải chuyện của bảng tra.
func (p *parser) tableColumn(t token) (f Field, ok bool, err error) {
	var ref *TableRef
	col := t.text
	switch alias, rest, dotted := strings.Cut(t.text, "."); {
	case dotted:
		for _, l := range p.lookups[p.openFrom:] {
			if l.As != alias {
				continue
			}
			// Hai cột của bảng first_seen đã được tạo lúc đọc lệnh, nên tên nào còn tới đây là tên không có.
			if l.Seen != 0 {
				return 0, false, errorf(t.pos, "%s is not a column of %s", t.text, l.Table).
					withHint("its columns are " + alias + "." + seenKnownColumn + " and " + alias + "." + seenAgeColumn)
			}
			ref, col = &l.TableRef, rest
		}
		switch {
		case ref != nil:
		case p.input != nil && p.closedBy == "":
			// Đọc bảng thì không có trường sự kiện nào: để tên này rơi xuống đó là so với một trường luôn rỗng.
			return 0, false, errorf(t.pos, "%s is not a column of lookup table %s", t.text, p.input.Table).
				withHint("column names use lowercase letters, digits and _")
		default:
			return 0, false, nil
		}
	case p.input != nil && p.closedBy == "":
		ref = &p.input.TableRef
	default:
		return 0, false, nil
	}
	if !ValidTableName(col) {
		return 0, false, errorf(t.pos, "%s is not a column of lookup table %s", col, ref.Table).
			withHint("column names use lowercase letters, digits and _")
	}
	if f, err = p.defineColumn(t.text, t.pos); err != nil {
		return 0, false, err
	}
	ref.Cols = append(ref.Cols, LookupColumn{Name: col, Field: f})
	return f, true, nil
}

// finishTables ghi lên từng lệnh bảng tra điều Bind cần mà chỉ biết khi đã đọc hết câu: bảng kết quả còn mở không, và
// những cột nào đã bị một lệnh bỏ.
func (p *parser) finishTables(plan *Plan) {
	removed := func(prefix string) []string {
		var out []string
		for name := range p.removed {
			if rest, ok := strings.CutPrefix(name, prefix); ok {
				out = append(out, rest)
			}
		}
		slices.Sort(out)
		return out
	}
	for _, l := range p.lookups[p.openFrom:] {
		l.show, l.hidden = true, removed(l.As+".")
	}
	if p.input != nil && p.closedBy == "" {
		p.input.show, p.input.hidden = true, removed("")
	}
	// Lệnh first_seen_* không có bảng nào để gắn, nên một câu chỉ có chúng chạy được ngay.
	plan.unbound = p.input != nil || slices.ContainsFunc(p.lookups, func(l *Lookup) bool { return l.Seen == 0 })
}

// tableRefs trả phần chung của mọi lệnh bảng tra của p, theo thứ tự chạy. Lệnh first_seen_* không đọc bảng tra nào nên
// không có trong đó: nó không có bản để gắn, ghi cạnh kết quả hay nạp.
func (p *Plan) tableRefs() []*TableRef {
	var out []*TableRef
	if p.Input != nil {
		out = append(out, &p.Input.TableRef)
	}
	for _, s := range slices.Concat(p.Pre, p.Post) {
		if l, ok := s.(*Lookup); ok && l.Seen == 0 {
			out = append(out, &l.TableRef)
		}
	}
	return out
}

// TableNames trả tên các bảng tra câu đọc, xếp và không trùng; rỗng khi câu không đọc bảng nào. Người chạy dùng nó để
// chỉ nạp đúng những bảng cần, và để xét quyền. Hàm thuần.
func (p *Plan) TableNames() []string {
	var out []string
	for _, r := range p.tableRefs() {
		out = append(out, r.Table)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TableUses trả bản của từng bảng mà p đã gắn, xếp theo tên; nil khi p chưa gắn hay không đọc bảng nào. Hàm thuần.
func (p *Plan) TableUses() []TableUse {
	var out []TableUse
	for _, r := range p.tableRefs() {
		if r.data != nil && !slices.ContainsFunc(out, func(u TableUse) bool { return u.Table == r.Table }) {
			out = append(out, TableUse{Table: r.Table, Version: r.data.Version()})
		}
	}
	slices.SortFunc(out, func(a, b TableUse) int { return strings.Compare(a.Table, b.Table) })
	return out
}

// Bind trả bản sao của p đã gắn vào các bảng của t, chạy được. Câu không đọc bảng nào thì trả chính p. p không đổi, nên
// một câu đã Compile được gắn lại mỗi khi bảng có bản mới, từ nhiều goroutine. Lỗi là *SyntaxError ở chỗ tên bảng: bảng
// không có, hay câu gọi một cột mà bản đang chạy không có. Không đọc gì ngoài t.
func (p *Plan) Bind(t Tables) (*Plan, error) {
	if len(p.TableNames()) == 0 {
		return p, nil
	}
	out := *p
	out.Pre, out.Post = slices.Clone(p.Pre), slices.Clone(p.Post)
	out.Extra, out.cols, out.Warnings = slices.Clone(p.Extra), slices.Clone(p.cols), slices.Clone(p.Warnings)
	out.unbound = false
	if p.Input != nil {
		in := *p.Input
		if err := out.bindInput(&in, t); err != nil {
			return nil, err
		}
		out.Input = &in
	}
	for _, stages := range [][]Stage{out.Pre, out.Post} {
		for i, s := range stages {
			if l, ok := s.(*Lookup); ok && l.Seen == 0 {
				bound := *l
				if err := out.bindLookup(&bound, t); err != nil {
					return nil, err
				}
				stages[i] = &bound
			}
		}
	}
	return &out, nil
}

// bind gắn phần chung: tìm bảng, và tìm số cột của từng cột câu gọi tên. r là bản chép, nên được sửa; các slice của nó
// được chép trước khi ghi.
func (r *TableRef) bind(t Tables) (columns []string, err error) {
	data, ok := t.Table(r.Table)
	if !ok {
		return nil, errorf(r.pos, "unknown lookup table %q", r.Table).withHint("siemctl lookup list shows the tables")
	}
	r.data, r.Cols, r.index = data, slices.Clone(r.Cols), make([]int, len(r.Cols))
	columns = data.Columns()
	for i, c := range r.Cols {
		j := slices.Index(columns, c.Name)
		if j < 0 {
			return nil, errorf(r.pos, "lookup table %q has no column %q", r.Table, c.Name).
				withHint("its columns are " + strings.Join(columns, ", "))
		}
		r.index[i] = j
	}
	return columns, nil
}

// addSlot cấp một ô mới trên p cho cột col (cột thứ j của bảng) của r, mang tên name trong câu, để in. ok = false khi
// câu đã hết ô; p khi đó mang một câu nhắc.
func (p *Plan) addSlot(r *TableRef, name string, j int, col string) (f Field, ok bool) {
	if len(p.Extra) >= maxSlots {
		const warning = "some lookup columns are not shown: name the ones you need with table"
		if !slices.Contains(p.Warnings, warning) {
			p.Warnings = append(p.Warnings, warning)
		}
		return 0, false
	}
	f = FieldExtra + Field(len(p.Extra)) //nolint:gosec // G115: len(Extra) < maxSlots
	p.Extra = append(p.Extra, name)
	r.Cols = append(r.Cols, LookupColumn{Name: col, Field: f})
	r.index = append(r.index, j)
	return f, true
}

// bindLookup gắn một lệnh lookup và, khi bảng kết quả còn mở, thêm vào cuối bảng các cột chưa gọi, theo thứ tự cột của
// bảng tra.
func (p *Plan) bindLookup(l *Lookup, t Tables) error {
	columns, err := l.bind(t)
	if err != nil {
		return err
	}
	if !l.show {
		return nil
	}
	for j, col := range columns {
		name := l.As + "." + col
		if slices.Contains(l.hidden, col) || slices.ContainsFunc(l.Cols, func(c LookupColumn) bool { return c.Name == col }) {
			continue
		}
		if f, ok := p.addSlot(&l.TableRef, name, j, col); ok {
			p.cols = append(p.cols, column{name: name, f: f})
		}
	}
	return nil
}

// bindInput gắn inputlookup. Khi bảng kết quả còn mở, cột của bảng tra đứng đầu theo đúng thứ tự của bảng, kể cả cột đã
// đổi tên, rồi tới các cột câu tạo ra.
func (p *Plan) bindInput(in *TableInput, t Tables) error {
	columns, err := in.bind(t)
	if err != nil {
		return err
	}
	if !in.show {
		return nil
	}
	named := len(in.Cols)
	var cols []column
	used := map[Field]bool{}
	for j, name := range columns {
		if i := slices.IndexFunc(in.Cols[:named], func(c LookupColumn) bool { return c.Name == name }); i >= 0 {
			// Cột đã bị "fields -" thì không còn trong bảng; cột đổi tên vẫn giữ ô của nó.
			if k := slices.IndexFunc(p.cols, func(c column) bool { return c.f == in.Cols[i].Field }); k >= 0 {
				cols, used[in.Cols[i].Field] = append(cols, p.cols[k]), true
			}
			continue
		}
		if slices.Contains(in.hidden, name) || slices.ContainsFunc(p.cols, func(c column) bool { return c.name == name }) {
			continue
		}
		if f, ok := p.addSlot(&in.TableRef, name, j, name); ok {
			cols = append(cols, column{name: name, f: f})
		}
	}
	for _, c := range p.cols {
		if !used[c.f] {
			cols = append(cols, c)
		}
	}
	p.cols = cols
	return nil
}

// apply ghi các cột của lệnh lên dòng r: ô của dòng khớp, hay thiếu khi không khớp. Ô rỗng của bảng cũng là thiếu. r
// phải có đủ ô extra của câu đã gắn.
//
// Lệnh first_seen_* không làm gì: kho đã điền hai cột lúc đưa dòng lên (scan), vì câu trả lời nằm ở bảng first_seen chứ
// không ở bộ nhớ. Chỉ bản sao của StubSeen tự điền.
func (l *Lookup) apply(r *Row) {
	if l.Seen != 0 {
		if l.stub {
			l.applyStub(r)
		}
		return
	}
	cells := l.find(r)
	for i, c := range l.Cols {
		v := ""
		if cells != nil {
			v = cells[l.index[i]]
		}
		r.set(c.Field, v)
	}
}

// find tra giá trị của Source. Trường nhiều giá trị (mảng trong unmapped) lấy phần tử đầu tiên khớp, như một phép so
// của câu đúng khi một phần tử bất kỳ đúng.
func (l *Lookup) find(r *Row) []string {
	if l.data == nil {
		return nil
	}
	if l.Source >= FieldExtra {
		for _, v := range r.extra[l.Source-FieldExtra] {
			if cells, ok := l.data.Find(v); ok {
				return cells
			}
		}
		return nil
	}
	cells, ok := l.data.Find(r.text(l.Source))
	if !ok {
		return nil
	}
	return cells
}

// tableScanner cho Run đọc bảng của inputlookup như một kho: mỗi dòng của bảng là một dòng, đúng thứ tự của bảng.
type tableScanner struct {
	in *TableInput
	at time.Time // giờ của mọi dòng: đầu khoảng được hỏi, để không dòng nào bị lọc theo giờ
}

// Scan thực hiện Scanner. Cột của bảng được đặt sẵn vào ô extra của dòng, và event_id là số thứ tự đếm ngược, để thứ tự
// mặc định (cùng giờ thì event_id lớn trước) là thứ tự của bảng.
func (s tableScanner) Scan(ctx context.Context, plan ScanPlan) iter.Seq2[Row, error] {
	return func(yield func(Row, error) bool) {
		n := s.in.data.Len()
		if plan.Max > 0 {
			n = min(n, plan.Max)
		}
		for i := range n {
			if i%ctxCheckEvery == 0 && ctx.Err() != nil {
				yield(Row{}, ctx.Err())
				return
			}
			cells := s.in.data.Row(i)
			row := Row{Time: s.at, extra: make([][]string, len(plan.Extra))}
			row.Values[FieldEventID] = fmt.Sprintf("%032x", s.in.data.Len()-i)
			for k, c := range s.in.Cols {
				row.set(c.Field, cells[s.in.index[k]])
			}
			if !yield(row, nil) {
				return
			}
		}
	}
}

// pushed trả l ở dạng kho dịch được. l phải đã gắn.
func (l *Lookup) pushed() StoreLookup {
	if l.Seen != 0 {
		seen := l.seenLookup()
		return StoreLookup{Source: l.Source, Columns: l.Cols, Seen: &seen}
	}
	return StoreLookup{Source: l.Source, Form: l.data.Form(), Dictionary: l.data.Dictionary(), Columns: l.Cols}
}

// storeSteps là những lệnh đứng trước stats mà kho làm hộ được.
type storeSteps struct {
	bins    []*Bin
	lookups []StoreLookup
	where   []Expr
}

// pushdown đọc các lệnh trên từng dòng đứng trước stats và trả phần kho làm hộ được.
//
// lookups và where là phần đầu của chuỗi lệnh, chưa gặp lệnh nào phụ thuộc thứ tự dòng (sort, head, tail, dedup) hay đổi
// giá trị (bin, hay một lệnh ghi đè ô của cột tra): lọc sớm theo chúng không đổi kết quả, nên câu quét được dùng để
// đọc ít dòng hơn. eval và rex chỉ thêm cột, nên đi qua; điều kiện gọi tới cột của chúng thì kho không dịch được và bỏ.
//
// whole báo kho gom được thay Go: mọi lệnh đều là lookup, where, table, fields, rename hay bin, và sau bin chỉ còn bin,
// table, fields, rename (lookup hay where đứng sau bin sẽ đọc giá trị đã chia ô, mà kho lọc trên giá trị gốc).
func pushdown(stages []Stage) (steps storeSteps, whole bool) {
	whole = true
	prefix := true // còn đang ở phần đầu mà lọc sớm không đổi kết quả
	taken := map[Field]bool{}
	for _, s := range stages {
		switch s := s.(type) {
		case *Lookup:
			if len(steps.bins) > 0 {
				return steps, false
			}
			if prefix {
				steps.lookups = append(steps.lookups, s.pushed())
				for _, c := range s.Cols {
					taken[c.Field] = true
				}
			}
		case *Where:
			if len(steps.bins) > 0 {
				return steps, false
			}
			if prefix {
				steps.where = append(steps.where, s.Cond)
			}
		case *Project, *Rename:
		case *Bin:
			steps.bins = append(steps.bins, s)
			prefix = false
		case *Eval:
			whole = false
			// Gán đè lên một cột tra thì các where sau nó đọc giá trị mới, không phải giá trị tra được.
			prefix = prefix && !slices.ContainsFunc(s.Assigns, func(a Assign) bool { return taken[a.Field] })
		case *Rex:
			whole = false
			prefix = prefix && !slices.ContainsFunc(s.Columns, func(c RexColumn) bool { return taken[c.Field] })
		default:
			return steps, false
		}
	}
	return steps, whole
}
