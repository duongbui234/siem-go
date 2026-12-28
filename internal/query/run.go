package query

import (
	"cmp"
	"context"
	"errors"
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"
)

// TimeRange là khoảng [From, To) theo thời gian của sự kiện. Luôn là tham số riêng, không nằm trong
// câu, để không câu nào quét cả kho vì quên nó. Khoảng trong ScanPlan và AggPlan luôn tròn mili giây.
type TimeRange struct{ From, To time.Time }

// Contains báo t nằm trong khoảng: tính From, không tính To.
func (r TimeRange) Contains(t time.Time) bool { return !t.Before(r.From) && t.Before(r.To) }

// millis làm tròn hai mốc LÊN mili giây, độ chính xác của cột time. Với giờ tròn mili giây thì
// khoảng mới chứa đúng những sự kiện của khoảng cũ, và kho nhận nó mà không phải cắt cụt.
func (r TimeRange) millis() TimeRange {
	ceil := func(t time.Time) time.Time {
		if down := t.Truncate(time.Millisecond); !down.Equal(t) {
			return down.Add(time.Millisecond)
		}
		return t
	}
	return TimeRange{From: ceil(r.From), To: ceil(r.To)}
}

// Limits là trần của một lần chạy (LLD 04 mục 5, INV-10). Giá trị zero không dùng được: bắt đầu từ
// DefaultLimits rồi sửa, để quên một trần thì lỗi ngay chứ không thành "không trần".
type Limits struct {
	ScanRows int // dòng Go đọc tối đa; quá thì stats lỗi, danh sách mang cờ "chưa đủ"
	Groups   int // nhóm giữ lại tối đa, giữ nhóm lớn nhất
	ListRows int // dòng tối đa của một câu danh sách
	// ListBytes là tổng byte các ô mà một danh sách giữ: dòng gốc dài hàng chục KiB, nên trần dòng một mình không
	// chặn được bộ nhớ.
	ListBytes int
}

// DefaultLimits là trần của bản cài.
func DefaultLimits() Limits {
	return Limits{ScanRows: 1_000_000, Groups: 100_000, ListRows: 100, ListBytes: 16 << 20}
}

// Row là một sự kiện kho đưa lên để Run tính. Values đánh chỉ số bằng Field, mọi giá trị là chuỗi:
// trường thiếu là "" (cổng hay original_size bằng 0, địa chỉ "::"), số viết thập phân, địa chỉ viết
// theo netip sau khi gỡ IPv4-mapped, event_id 32 hex chữ thường, FieldUnmapped là đối tượng JSON thô.
// Kho chỉ cần điền các trường trong ScanPlan.Fields.
type Row struct {
	Time   time.Time
	Values [NumFields]string // ô FieldCount chỉ Run dùng, cho where sau stats
	// extra[i] là các giá trị của trường động FieldExtra+i: Run điền "unmapped.*" từ Values[FieldUnmapped], eval điền
	// cột của nó.
	extra [][]string
	env   *env // giờ, múi giờ và cờ của lần chạy, cho các hàm
	// lower là raw_data đã hạ A–Z, tính một lần cho mọi phép tìm từ của câu.
	lower   string
	lowered bool
	// seq là chỗ của dòng theo thứ tự mặc định (thứ tự đến), để sort phân thắng; ev là bằng chứng của dòng sau stats;
	// keys là khoá sắp xếp mà sort đang dùng.
	seq  int
	ev   *Evidence
	keys []sortKey
}

// rawLower trả raw_data đã hạ A–Z.
func (r *Row) rawLower() string {
	if !r.lowered {
		r.lower, r.lowered = lowerASCII(r.Values[FieldRawData]), true
	}
	return r.lower
}

// ScanPlan là thứ Run cần đọc.
type ScanPlan struct {
	Filter Expr // điều kiện của câu; kho được lọc rộng hơn, không bao giờ hẹp hơn
	Range  TimeRange
	// Sources là tập nguồn được đọc. Kho thêm nó thành điều kiện; Run lọc lại mỗi dòng.
	Sources Sources
	Fields  []Field // trường Run sẽ đọc, xếp theo số, không trùng; Time luôn phải có
	// Extra là tên các trường động của câu, để Run tách từ FieldUnmapped. Kho không cần đọc nó.
	Extra []string
	// NewestFirst: cho câu danh sách. Dòng mới hơn đến trước, cùng giờ thì event_id lớn trước, mỗi
	// event_id một dòng (bản mới nhất). false: cho phép gom, kho đưa MỌI dòng, kể cả bản trùng.
	NewestFirst bool
	// Max: kho lọc được ĐÚNG HẲN Filter thì chỉ cần đưa Max dòng; lọc gần đúng thì không được cắt,
	// vì cắt trước khi Go lọc là trả thiếu.
	Max int
}

// AggPlan là phép gom Run giao cho kho.
type AggPlan struct {
	Filter    Expr
	Range     TimeRange
	Sources   Sources // tập nguồn được đọc; kho phải lọc đúng hẳn theo nó
	By        []Field
	MaxGroups int // kho trả tối đa MaxGroups+1 nhóm, lớn nhất trước; thêm một để Run biết là còn nữa
}

// Scanner đọc sự kiện. Được trả THỪA dòng (Run lọc lại), không được trả THIẾU: đọc không xong vì bất
// cứ lý do gì thì phải đưa ra lỗi, không được dừng êm. Vòng lặp dừng sớm thì iterator phải tự trả
// tài nguyên trước khi trả về.
type Scanner interface {
	Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error]
}

// Aggregator gom ngay trong kho. ok = false khi không lọc được ĐÚNG HẲN Filter; khi đó Run tự gom.
// Rows[i] là giá trị các trường By theo thứ tự (dạng như Row.Values), Evidence[i] là bằng chứng của
// nhóm đó, Evidence[i].Events là số đếm.
type Aggregator interface {
	Aggregate(ctx context.Context, p AggPlan) (t Table, ok bool, err error)
}

// Store là thứ query cần ở kho. Aggregator được để nil: khi đó mọi phép gom chạy bằng Go.
type Store struct {
	Scanner    Scanner
	Aggregator Aggregator
}

// Table là kết quả của một câu.
type Table struct {
	Columns  []string
	Rows     [][]string
	Evidence []Evidence // cùng thứ tự với Rows; rỗng khi không có stats
	Partial  bool       // "chưa đủ": chạm một trần, còn sự kiện hay nhóm chưa hiện
	Flags    []string   // trần nào đã chạm (các hằng Flag…); có phần tử khi và chỉ khi Partial
	Path     string     // PathClickHouse hay PathGo: phép gom chạy ở đâu
}

// Các giá trị của Table.Flags.
const (
	FlagScannedRows  = "scanned-rows"  // Go đọc đủ ScanRows dòng mà kho còn
	FlagStoredRows   = "stored-rows"   // đã giữ đủ số dòng của một danh sách, còn sự kiện khớp
	FlagStoredBytes  = "stored-bytes"  // đã giữ đủ số byte của một danh sách
	FlagGroups       = "groups"        // nhiều nhóm hơn trần, chỉ giữ các nhóm lớn nhất
	FlagStringLength = "string-length" // một hàm đã cắt bớt chữ nó sinh ra ở 8 KiB
	FlagSort         = "sort"          // sort không nêu N đã bỏ những dòng sau dòng thứ 10.000
)

// flagBuffer đưa vào bảng các trần mà sort hay tail đã chạm.
func (t *Table) flagBuffer(b *buffer) {
	if b.sortCut {
		t.cut(FlagSort)
	}
	if b.bytesCut && !slices.Contains(t.Flags, FlagStoredBytes) {
		t.cut(FlagStoredBytes)
	}
}

// cut đánh dấu t "chưa đủ" vì trần flag.
func (t *Table) cut(flag string) {
	t.Partial = true
	t.Flags = append(t.Flags, flag)
}

// ErrBusy là lỗi của kho khi đang chạy quá số câu cho phép: chạy lại sau chút là được.
var ErrBusy = errors.New("the store is running too many queries")

// Hai giá trị của Table.Path.
const (
	PathClickHouse = "clickhouse"
	PathGo         = "go"
)

// Evidence là bằng chứng của một nhóm, có sẵn mà câu không phải khai: cảnh báo dựng từ nó.
type Evidence struct {
	Events      uint64   // số event_id khác nhau
	Sources     []string // xếp theo tên, không trùng
	First, Last time.Time
}

// Các trần mà LimitError nói tới.
const (
	LimitRows   = "rows"
	LimitTime   = "time"
	LimitMemory = "memory"
)

// LimitError là câu chạm một trần mà không trả được kết quả đúng: phải thu khoảng thời gian hay thêm
// điều kiện. Kho cũng báo bằng kiểu này, nên người gọi chỉ phải biết một kiểu.
type LimitError struct {
	Limit string // LimitRows, LimitTime hay LimitMemory
	Err   error  // lỗi của kho, nil khi trần là của Go
}

// Error nói trần nào và làm gì tiếp.
func (e *LimitError) Error() string {
	s := "query exceeded the " + e.Limit + " limit: narrow the time range or add filters"
	if e.Err != nil {
		s += " (" + e.Err.Error() + ")"
	}
	return s
}

// Unwrap trả lỗi của kho.
func (e *LimitError) Unwrap() error { return e.Err }

// Run chạy câu p trên s trong khoảng r, chỉ đọc sự kiện của các nguồn src. Mọi dòng kho đưa lên đều được lọc lại
// bằng Go, cả theo src; kho chỉ được gom hộ khi lọc đúng hẳn và không có lệnh nào đứng trước stats (INV-08). Phần sau
// stats (xếp thứ tự, trần nhóm, where, eval) luôn chạy ở đây để hai đường ra cùng một bảng.
//
// Trả *LimitError khi stats đọc quá ScanRows dòng: một con số đếm trên nửa dữ liệu là con số sai.
// Lỗi của kho được trả nguyên, không bao giờ kèm bảng dở. Chặn cho tới khi xong hay ctx bị huỷ; gọi
// đồng thời được nếu s cho phép.
func Run(ctx context.Context, s Store, p *Plan, r TimeRange, src Sources, l Limits) (Table, error) {
	if !r.From.Before(r.To) {
		return Table{}, errors.New("query: the time range is empty")
	}
	if l.ScanRows < 1 || l.Groups < 1 || l.ListRows < 1 || l.ListBytes < 1 {
		return Table{}, errors.New("query: limits are not set; start from DefaultLimits")
	}
	r = r.millis()
	e := &env{now: p.clock.now, zone: p.clock.zone}
	var t Table
	var err error
	if p.Stats == nil {
		t, err = list(ctx, s.Scanner, p, e, r, src, l)
	} else {
		t, err = stats(ctx, s, p, e, r, src, l)
	}
	if err != nil {
		return Table{}, err
	}
	if e.cut {
		t.cut(FlagStringLength)
	}
	return t, nil
}

// feed biến việc đọc kho thành một dãy dòng cho chuỗi lệnh. Sau khi dãy hết, cut và err nói việc đọc có trọn không.
type feed struct {
	ctx  context.Context
	s    Scanner
	plan ScanPlan
	e    *env
	max  int
	// unique bỏ bản thứ hai của một event_id. Chỉ đúng khi kho đưa mới trước, lúc đó bản tới trước là bản mới nhất.
	unique bool
	cut    bool
	err    error
}

// rows là iter.Seq của các dòng khớp bộ lọc, đánh số theo thứ tự đến. Người nhận dừng thì việc đọc kho dừng theo.
func (f *feed) rows(yield func(*Row) bool) {
	var seen map[string]struct{}
	if f.unique {
		seen = make(map[string]struct{})
	}
	seq := 0
	f.cut, f.err = scan(f.ctx, f.s, f.plan, f.e, f.max, func(row *Row) bool {
		if f.unique {
			id := row.Values[FieldEventID]
			if _, dup := seen[id]; dup {
				return true
			}
			// Ghi nhận trước khi chạy lệnh: bản mới nhất quyết định, bản cũ không được lọt vào khi bản mới bị where bỏ.
			seen[id] = struct{}{}
		}
		row.seq = seq
		seq++
		return yield(row)
	})
}

// stats chạy câu có phép gom: ở kho khi được, không thì ở Go.
func stats(ctx context.Context, s Store, p *Plan, e *env, r TimeRange, src Sources, l Limits) (Table, error) {
	// Kho gom trên cột của nó: một lệnh đứng trước stats hay một cột do câu tạo sau "by" thì phải gom ở Go.
	pushable := len(p.Pre) == 0 && !slices.ContainsFunc(p.Stats.By, func(f Field) bool { return f >= FieldExtra })
	if s.Aggregator != nil && pushable {
		t, ok, err := s.Aggregator.Aggregate(ctx, AggPlan{Filter: p.Filter, Range: r, Sources: src, By: p.Stats.By, MaxGroups: l.Groups})
		if err != nil {
			return Table{}, err
		}
		if ok {
			if len(t.Rows) != len(t.Evidence) || slices.ContainsFunc(t.Rows, func(by []string) bool { return len(by) != len(p.Stats.By) }) {
				return Table{}, errors.New("query: the aggregator returned a malformed table")
			}
			groups := make([]group, len(t.Rows))
			for i := range t.Rows {
				// Kho đã lọc theo src; nguồn lạ trong bằng chứng nghĩa là nó lọc sai, và bảng đó không được trả.
				if slices.ContainsFunc(t.Evidence[i].Sources, func(id string) bool { return !src.Allows(id) }) {
					return Table{}, errors.New("query: the aggregator returned a source outside the allowed set")
				}
				groups[i] = group{by: t.Rows[i], evidence: t.Evidence[i]}
			}
			return finish(p, e, groups, l, PathClickHouse), nil
		}
	}
	groups, err := aggregate(ctx, s.Scanner, p, e, r, src, l)
	if err != nil {
		return Table{}, err
	}
	return finish(p, e, groups, l, PathGo), nil
}

// sortLimit là lý do của LimitError khi lệnh trước stats đã bỏ bớt dòng: đếm trên phần còn lại là đếm sai.
var errCutBeforeStats = errors.New("sort or tail kept only part of the events that stats would count")

// listFields là các cột mặc định của câu danh sách, đứng sau cột time.
var listFields = []Field{FieldEventID, FieldSourceID, FieldClassUID, FieldUserName, FieldSrcIP, FieldRawData}

// defaultColumns là bảng của một câu danh sách trước khi lệnh nào đổi nó.
func defaultColumns() []column {
	out := []column{{name: FieldTime.String(), f: FieldTime}}
	for _, f := range listFields {
		out = append(out, column{name: f.String(), f: f})
	}
	return out
}

// timeLayout là giờ có đúng mili giây, bằng độ chính xác của cột time trong kho.
const timeLayout = "2006-01-02T15:04:05.000Z07:00"

// ctxCheckEvery là số dòng giữa hai lần hỏi ctx trong vòng lọc.
const ctxCheckEvery = 64 // một dòng 64 KiB qua một regex lớn có thể mất hàng chục ms

// scan đọc kho theo plan, lọc lại khoảng thời gian và điều kiện bằng Go, đưa dòng khớp cho keep.
// keep trả false thì dừng. cut = true khi kho còn dòng sau khi đã đọc maxRows.
func scan(ctx context.Context, s Scanner, plan ScanPlan, e *env, maxRows int, keep func(*Row) bool) (cut bool, err error) {
	read := 0
	for row, err := range s.Scan(ctx, plan) {
		if err != nil {
			return false, err
		}
		if read == maxRows {
			return true, nil
		}
		if read++; read%ctxCheckEvery == 0 && ctx.Err() != nil {
			return false, ctx.Err()
		}
		row.env = e
		if len(plan.Extra) > 0 {
			row.extra = unmappedValues(row.Values[FieldUnmapped], plan.Extra)
		}
		// Điều kiện nguồn xét riêng: mọi plan đều đọc trường source_id (listFields và aggregate).
		if !plan.Range.Contains(row.Time) || !plan.Sources.Allows(row.Values[FieldSourceID]) || !match(plan.Filter, &row) {
			continue
		}
		if !keep(&row) {
			return false, nil
		}
	}
	// Kho phải đưa ra lỗi khi bị huỷ; hỏi thêm một lần để một kho dừng êm không thành kết quả "đủ".
	return false, ctx.Err()
}

// list chạy câu không có stats: sự kiện khớp, mới nhất trước, mỗi event_id một dòng, qua chuỗi lệnh.
func list(ctx context.Context, s Scanner, p *Plan, e *env, r TimeRange, src Sources, l Limits) (Table, error) {
	t := Table{Path: PathGo}
	base := []Field{FieldEventID, FieldSourceID} // bỏ trùng và lọc nguồn đọc chúng dù bảng không in
	for _, c := range p.cols {
		t.Columns = append(t.Columns, c.name)
		if c.f < FieldExtra {
			base = append(base, c.f)
		}
	}
	plan := ScanPlan{Filter: p.Filter, Range: r, Sources: src, Fields: fieldsOf(p, base), Extra: p.Extra, NewestFirst: true, Max: l.ListRows + 1}
	// Một lệnh bỏ dòng hay phải xem cả tập thì kho không được cắt ở số dòng của danh sách. head chỉ lấy phần đầu, nên
	// đi cùng được.
	if slices.ContainsFunc(p.Pre, func(s Stage) bool {
		switch s.(type) {
		case *Where, *Sort, *Tail, *Dedup:
			return true
		}
		return false
	}) {
		plan.Max = l.ScanRows + 1
	}
	source := &feed{ctx: ctx, s: s, plan: plan, e: e, max: l.ScanRows, unique: true}
	held := &buffer{budget: bufferFactor * l.ListBytes}
	size := 0
	for row := range chain(source.rows, p.Pre, held) {
		if len(t.Rows) == l.ListRows {
			t.cut(FlagStoredRows) // còn ít nhất một sự kiện nữa
			break
		}
		out := make([]string, len(p.cols))
		for i, c := range p.cols {
			out[i] = row.text(c.f)
			size += len(out[i])
		}
		if size > l.ListBytes {
			t.cut(FlagStoredBytes)
			break
		}
		t.Rows = append(t.Rows, out)
	}
	if source.err != nil {
		return Table{}, source.err
	}
	if source.cut {
		t.cut(FlagScannedRows)
	}
	t.flagBuffer(held)
	return t, nil
}

// fieldsOf gộp các cột của kho mà bộ lọc và các lệnh đọc với base, xếp theo số, không trùng. Cột không được liệt kê thì
// kho không đọc và Go thấy rỗng, nên thiếu một nhánh ở đây là trả thiếu. Trường động và FieldTime không có cột;
// "unmapped.*" đọc qua FieldUnmapped.
func fieldsOf(p *Plan, base []Field) []Field {
	var used [NumFields]bool
	mark := func(f Field) {
		if f < NumFields {
			used[f] = true
		}
	}
	p.walk(func(e Expr) {
		switch n := e.(type) {
		case *Compare:
			mark(n.Field)
		case *Has:
			mark(n.Field)
		case *In:
			mark(n.Field)
		case *Like:
			mark(n.Field)
		case *CIDR:
			mark(n.Field)
		case *Regex:
			mark(n.Field)
		case *Substr:
			mark(n.Field)
		case *Text:
			mark(FieldRawData)
		case *IOC:
			if n.addr {
				mark(FieldSrcIP)
				mark(FieldDstIP)
			} else {
				mark(FieldDNSQuery)
				mark(FieldRawData)
			}
		}
	}, func(n Node) {
		// Sau stats mọi tên trỏ vào cột của bảng; đánh dấu cả chúng thì chỉ đọc thừa, không sai.
		if ref, ok := n.(*Ref); ok {
			mark(ref.Field)
		}
	})
	for _, s := range slices.Concat(p.Pre, p.Post) {
		reads(s, mark)
	}
	if slices.ContainsFunc(p.Extra, func(name string) bool { return strings.HasPrefix(name, unmappedPrefix) }) {
		mark(FieldUnmapped)
	}
	for _, f := range base {
		mark(f)
	}
	used[FieldCount] = false // không phải cột của kho
	var out []Field
	for f, ok := range used {
		if ok {
			out = append(out, Field(f)) //nolint:gosec // G115: chỉ số nằm trong mảng dài NumFields
		}
	}
	return out
}

// group là một nhóm đang gom: giá trị các trường by và bằng chứng.
type group struct {
	by       []string
	evidence Evidence
}

// see mở rộng giờ đầu, giờ cuối của nhóm để chứa dòng này. Gọi cho MỌI dòng, kể cả bản trùng: hai
// bản của một sự kiện có thể mang giờ khác nhau (dòng không có giờ lấy giờ nhận, mà lô gửi lại được
// nhận lúc khác), và kho lấy min, max trên mọi bản.
func (g *group) see(t time.Time) {
	e := &g.evidence
	if e.Events == 0 || t.Before(e.First) {
		e.First = t
	}
	if e.Events == 0 || t.After(e.Last) {
		e.Last = t
	}
}

// count tính thêm một sự kiện khác nhau vào nhóm.
func (g *group) count(row *Row) {
	e := &g.evidence
	e.Events++
	// Một nhóm có ít nguồn, nên mảng đã xếp rẻ hơn một map riêng cho mỗi nhóm.
	source := row.Values[FieldSourceID]
	if i, found := slices.BinarySearch(e.Sources, source); !found {
		e.Sources = slices.Insert(e.Sources, i, source)
	}
}

// aggregate gom bằng Go: đếm event_id khác nhau theo giá trị nguyên văn của các trường by. Gom hết
// mọi nhóm rồi mới cắt trần nhóm ở finish, nên số của nhóm được giữ luôn đúng; bộ nhớ bị chặn bởi
// trần dòng quét.
func aggregate(ctx context.Context, s Scanner, p *Plan, e *env, r TimeRange, src Sources, l Limits) ([]group, error) {
	by := p.Stats.By
	base := []Field{FieldEventID, FieldSourceID}
	for _, f := range by {
		if f < FieldExtra {
			base = append(base, f)
		}
	}
	// head, tail, sort, dedup chọn dòng theo thứ tự: khi đó đọc mới trước và bỏ bản trùng trước chuỗi lệnh, như câu
	// danh sách, để "head 10" là mười sự kiện chứ không phải mười bản ghi.
	ordered := reordering(p.Pre)
	plan := ScanPlan{Filter: p.Filter, Range: r, Sources: src, Max: l.ScanRows + 1, Extra: p.Extra, Fields: fieldsOf(p, base), NewestFirst: ordered}
	source := &feed{ctx: ctx, s: s, plan: plan, e: e, max: l.ScanRows, unique: ordered}
	held := &buffer{budget: bufferFactor * l.ListBytes}
	var groups []group
	index := make(map[[maxBy]string]int) // giá trị by → vị trí trong groups
	type member struct {
		group int
		id    string
	}
	seen := make(map[member]struct{}) // một map cho mọi nhóm, rẻ hơn mỗi nhóm một map
	for row := range chain(source.rows, p.Pre, held) {
		var key [maxBy]string
		for i, f := range by {
			key[i] = row.text(f)
		}
		g, ok := index[key]
		if !ok {
			g = len(groups)
			index[key] = g
			groups = append(groups, group{by: slices.Clone(key[:len(by)])})
		}
		groups[g].see(row.Time)
		m := member{g, row.Values[FieldEventID]}
		if _, dup := seen[m]; !dup {
			seen[m] = struct{}{}
			groups[g].count(row)
		}
	}
	switch {
	case source.err != nil:
		return nil, source.err
	case source.cut:
		return nil, &LimitError{Limit: LimitRows}
	case held.sortCut || held.bytesCut:
		return nil, &LimitError{Limit: LimitRows, Err: errCutBeforeStats}
	}
	return groups, nil
}

// finish làm phần chung của hai đường: xếp theo số đếm rồi theo các cột by (ADR-0033), cắt còn
// l.Groups nhóm, rồi chạy where và eval sau stats. Cắt trước where để hai đường giữ cùng tập nhóm: kho cũng
// chỉ trả các nhóm lớn nhất.
func finish(p *Plan, e *env, groups []group, l Limits, path string) Table {
	by := p.Stats.By
	// Không có by thì luôn ra một dòng, kể cả khi không đếm được gì.
	if len(by) == 0 && len(groups) == 0 {
		groups = []group{{}}
	}
	slices.SortFunc(groups, func(a, b group) int {
		if c := cmp.Compare(b.evidence.Events, a.evidence.Events); c != 0 {
			return c
		}
		for i, f := range by {
			if c := compareValues(f, a.by[i], b.by[i]); c != 0 {
				return c
			}
		}
		return 0
	})
	t := Table{Path: path}
	for _, c := range p.cols {
		t.Columns = append(t.Columns, c.name)
	}
	if len(groups) > l.Groups {
		groups = groups[:l.Groups]
		t.cut(FlagGroups)
	}
	// Mỗi nhóm thành một dòng mang bằng chứng của nó, theo thứ tự vừa xếp: đó là thứ tự mặc định sau stats.
	rows := func(yield func(*Row) bool) {
		for i, g := range groups {
			row := &Row{env: e, seq: i}
			if len(p.Extra) > 0 {
				row.extra = make([][]string, len(p.Extra))
			}
			for j, f := range by {
				row.put(f, g.by[j])
			}
			row.Values[FieldCount] = strconv.FormatUint(g.evidence.Events, 10)
			// Kho được trả nguồn không theo thứ tự; nhóm rỗng không có giờ đầu, giờ cuối.
			ev := g.evidence
			slices.Sort(ev.Sources)
			if ev.Events == 0 {
				ev = Evidence{}
			}
			row.ev = &ev
			if match(p.Having, row) && !yield(row) {
				return
			}
		}
	}
	held := &buffer{budget: bufferFactor * l.ListBytes}
	for row := range chain(rows, p.Post, held) {
		out := make([]string, len(p.cols))
		for i, c := range p.cols {
			out[i] = row.text(c.f)
		}
		t.Rows = append(t.Rows, out)
		t.Evidence = append(t.Evidence, *row.ev)
	}
	t.flagBuffer(held)
	return t
}
