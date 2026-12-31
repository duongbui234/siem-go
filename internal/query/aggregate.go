package query

import (
	"cmp"
	"container/heap"
	"context"
	"crypto/sha256"
	"iter"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Tệp này gom bằng Go (LLD 08 mục 3.7): chia dòng vào nhóm, giữ trạng thái của từng phép gộp, và giữ số nhóm trong
// trần. Đổi nhóm thành bảng ở pivot.go.

const (
	// maxValues là số giá trị values giữ cho một nhóm, các giá trị nhỏ nhất theo thứ tự khoá.
	maxValues = 100
	// gatherFactor là số lần trần byte của một kết quả mà khoá nhóm và trạng thái các phép gộp được chiếm.
	gatherFactor = 16
)

// group là một nhóm đang gom: khoá, bằng chứng và trạng thái của từng phép.
type group struct {
	by     []string // giá trị các khoá dòng, theo Stats.Keys()
	series []string // các phần tử của đường, đã xếp và không trùng; chỉ khi chia đường
	bucket int64    // đầu ô thời gian (UnixNano); chỉ timechart
	other  bool     // nhóm kho đã gộp mọi đường ngoài những đường đầu

	evidence Evidence
	cells    []cell // một ô mỗi phép của Stats.Aggs
	size     int    // byte khoá và trạng thái, trả lại khi nhóm bị loại
}

// see mở rộng giờ đầu, giờ cuối của nhóm để chứa dòng này. Gọi cho MỌI bản của sự kiện trong nhóm: hai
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

// compareGroups xếp hai nhóm theo thứ tự khoá: ô thời gian, khoá dòng, rồi đường. Đây là thứ tự quyết định nhóm nào
// được giữ khi quá trần, nên nó phải giống ORDER BY của kho.
func (s *Stats) compareGroups(a, b *group) int {
	if c := cmp.Compare(a.bucket, b.bucket); c != 0 {
		return c
	}
	for i, f := range s.Keys() {
		if c := compareValues(f, a.by[i], b.by[i]); c != 0 {
			return c
		}
	}
	if f, ok := s.SeriesField(); ok {
		return slices.CompareFunc(a.series, b.series, func(x, y string) int { return compareValues(f, x, y) })
	}
	return 0
}

// gathered là kết quả gom, trước khi thành bảng.
type gathered struct {
	groups []*group
	// cut: đã có nhóm bị bỏ vì quá trần; số của các nhóm còn lại vẫn đúng.
	cut bool
	// totals là số sự kiện có trường của top, rare trong mỗi nhóm "by" (khoá rỗng khi không có "by").
	totals  map[string]uint64
	buckets []time.Time // các ô của timechart, theo thứ tự thời gian
}

// largestFirst là heap các nhóm đang giữ, gốc là nhóm có khoá lớn nhất: một khoá mới chỉ phải so với nó.
type largestFirst struct {
	groups []*group
	s      *Stats
}

// Len, Less, Swap, Push và Pop làm largestFirst thành heap.Interface.
func (h *largestFirst) Len() int { return len(h.groups) }

// Less đảo chiều: phần tử "nhỏ nhất" của heap là nhóm có khoá lớn nhất.
func (h *largestFirst) Less(i, j int) bool { return h.s.compareGroups(h.groups[i], h.groups[j]) > 0 }

// Swap đổi chỗ hai nhóm.
func (h *largestFirst) Swap(i, j int) { h.groups[i], h.groups[j] = h.groups[j], h.groups[i] }

// Push thêm một *group; chỉ heap.Push gọi.
func (h *largestFirst) Push(x any) { h.groups = append(h.groups, x.(*group)) } //nolint:forcetypeassert // chỉ collector đẩy, và chỉ đẩy *group

// Pop lấy phần tử cuối mảng; chỉ heap.Pop gọi.
func (h *largestFirst) Pop() any {
	last := h.groups[len(h.groups)-1]
	h.groups[len(h.groups)-1] = nil
	h.groups = h.groups[:len(h.groups)-1]
	return last
}

// groupKey là khoá tra nhóm.
type groupKey struct {
	bucket int64
	by     [maxBy]string
	series string // các phần tử của đường, mỗi phần tử có độ dài đứng trước
}

// collector chia các dòng vào nhóm. Dùng cho một lần chạy, một goroutine.
type collector struct {
	s     *Stats
	e     *env
	max   int  // trần số nhóm
	all   bool // giữ mọi nhóm, cắt sau (luật, ADR-0036)
	index map[groupKey]*group
	heap  largestFirst
	// seen là mọi sự kiện đã gặp, kèm các nhóm nhận nó, để bản sau chỉ mở rộng giờ đầu, giờ cuối.
	seen    map[string][]*group
	id      string // event_id của dòng đang chia
	cut     bool
	held    int // byte đang giữ
	budget  int
	totals  map[string]uint64
	zone    *time.Location
	span    time.Duration
	keys    []Field
	key     groupKey
	seriesV []string // các phần tử của đường trên dòng đang chia
}

// newCollector dựng bộ gom cho lệnh s.
func newCollector(s *Stats, e *env, l Limits) *collector {
	c := &collector{
		s: s, e: e, max: l.Groups, all: l.LargestGroups, budget: gatherFactor * l.ListBytes,
		index: make(map[groupKey]*group), seen: make(map[string][]*group), keys: s.Keys(),
		heap: largestFirst{s: s},
	}
	if s.Cmd == GatherTop || s.Cmd == GatherRare {
		c.totals = make(map[string]uint64)
	}
	return c
}

// newest giữ của dãy in đúng bản đầu tiên của mỗi event_id, tức bản mới nhất khớp bộ lọc vì kho đưa mới trước. Đặt
// TRƯỚC chuỗi lệnh, như câu danh sách: bản mới quyết định, nên "where" bỏ nó thì bản cũ không được đếm thay, và
// "head 10" là mười sự kiện chứ không phải mười bản ghi. Bản cũ chỉ mở rộng giờ đầu, giờ cuối của các nhóm mà bản mới
// đã vào, vì hai giờ đó tính trên mọi bản như ở đường kho; bản mới không vào nhóm nào thì không làm gì. Một bảng seen
// dùng cho cả hai việc, vì ở triệu dòng mỗi bảng theo event_id là hàng chục MB.
func (c *collector) newest(in iter.Seq[*Row]) iter.Seq[*Row] {
	return func(yield func(*Row) bool) {
		for row := range in {
			id := row.Values[FieldEventID]
			if groups, dup := c.seen[id]; dup {
				for _, g := range groups {
					g.see(row.Time)
				}
				continue
			}
			c.seen[id] = nil // ghi nhận trước khi chạy lệnh, cho cả bản bị lệnh bỏ
			if !yield(row) {
				return
			}
		}
	}
}

// add chia một dòng vào các nhóm của nó. Người gọi bảo đảm mỗi sự kiện tới đây nhiều nhất một lần (newest). Trường danh
// sách làm khoá dòng thì sự kiện được tính vào từng phần tử (ADR-0033). Lỗi là *LimitError khi trạng thái quá budget
// byte.
func (c *collector) add(row *Row) error {
	c.id = row.Values[FieldEventID]
	c.key = groupKey{}
	if c.s.Cmd == GatherTimechart {
		c.key.bucket = bucketStart(row.Time, c.span, c.zone).UnixNano()
	}
	c.seriesV = nil
	if f, ok := c.s.SeriesField(); ok {
		c.seriesV = distinct(row, f)
		slices.SortFunc(c.seriesV, func(x, y string) int { return compareValues(f, x, y) })
		var b strings.Builder
		for _, v := range c.seriesV {
			b.WriteString(strconv.Itoa(len(v)) + ":" + v)
		}
		c.key.series = b.String()
	}
	if err := c.expand(row, 0); err != nil {
		return err
	}
	if c.held > c.budget {
		return &LimitError{Limit: LimitMemory}
	}
	return nil
}

// expand đặt khoá dòng thứ i trở đi rồi đưa dòng vào nhóm của mỗi bộ. Đệ quy sâu nhất maxBy.
func (c *collector) expand(row *Row, i int) error {
	if i == len(c.keys) {
		c.put(row)
		return nil
	}
	f := c.keys[i]
	values := distinct(row, f)
	// top, rare bỏ sự kiện không có trường chính (phần tử cuối của By); tổng tính theo nhóm "by".
	if c.totals != nil && i == len(c.keys)-1 {
		if len(values) == 1 && values[0] == "" {
			return nil
		}
		c.countTotal()
	}
	for _, v := range values {
		c.key.by[i] = v
		if err := c.expand(row, i+1); err != nil {
			return err
		}
	}
	return nil
}

// countTotal tính sự kiện đang chia vào tổng của nhóm "by" đang dựng. Gọi một lần cho mỗi giá trị "by" khác nhau của sự
// kiện, nên không sự kiện nào tính hai lần vào một tổng.
func (c *collector) countTotal() {
	var group string
	if len(c.keys) == 2 {
		group = c.key.by[0]
	}
	c.totals[group]++
}

// elements trả mọi giá trị của f trên dòng, kể cả phần tử trùng của một trường danh sách; thiếu là một giá trị "". Kết
// quả dùng chung bộ nhớ với dòng: người gọi chỉ được đọc.
func elements(row *Row, f Field) []string {
	if f >= FieldExtra {
		if i := int(f - FieldExtra); i < len(row.extra) && len(row.extra[i]) > 0 {
			return row.extra[i]
		}
		return []string{""}
	}
	return []string{row.text(f)}
}

// distinct trả các giá trị khác nhau của f trên dòng, dùng cho khoá gom và đường: sự kiện mang ["a","a"] được tính vào
// nhóm "a" một lần (LLD 08 mục 3.7).
func distinct(row *Row, f Field) []string {
	out := elements(row, f)
	if len(out) > 1 {
		out = slices.Clone(out)
		slices.Sort(out)
		out = slices.Compact(out)
	}
	return out
}

// put đưa dòng vào nhóm của khoá đang dựng. Quá trần thì giữ các nhóm có khoá nhỏ nhất: nhóm lớn nhất đang giữ nhường
// chỗ cho khoá nhỏ hơn. Khoá đã bị loại luôn lớn hơn mọi khoá đang giữ, nên không bao giờ quay lại với số thiếu.
func (c *collector) put(row *Row) {
	g := c.index[c.key]
	if g == nil {
		g = &group{
			by:     slices.Clone(c.key.by[:len(c.keys)]),
			series: c.seriesV,
			bucket: c.key.bucket,
			cells:  make([]cell, len(c.s.Aggs)),
			size:   64 + len(c.key.series),
		}
		for _, v := range g.by {
			g.size += len(v)
		}
		switch {
		case c.all:
		case c.heap.Len() < c.max:
			heap.Push(&c.heap, g)
		case c.s.compareGroups(g, c.heap.groups[0]) < 0:
			old := c.heap.groups[0]
			delete(c.index, c.keyOf(old))
			c.held -= old.size
			c.heap.groups[0] = g
			heap.Fix(&c.heap, 0)
			c.cut = true
		default:
			c.cut = true
			return
		}
		c.index[c.key] = g
		c.held += g.size
	}
	g.see(row.Time)
	c.seen[c.id] = append(c.seen[c.id], g)
	g.count(row)
	for i, a := range c.s.Aggs {
		n := g.cells[i].add(a, row, c.e)
		g.size += n
		c.held += n
	}
}

// keyOf dựng lại khoá tra của một nhóm đang giữ.
func (c *collector) keyOf(g *group) groupKey {
	k := groupKey{bucket: g.bucket}
	copy(k.by[:], g.by)
	var b strings.Builder
	for _, v := range g.series {
		b.WriteString(strconv.Itoa(len(v)) + ":" + v)
	}
	k.series = b.String()
	return k
}

// gathered trả các nhóm đã gom.
func (c *collector) gathered() *gathered {
	out := &gathered{cut: c.cut, totals: c.totals}
	if c.all {
		for _, g := range c.index {
			out.groups = append(out.groups, g)
		}
	} else {
		out.groups = c.heap.groups
	}
	return out
}

// cell là trạng thái của một phép gộp trong một nhóm. Chỉ những ô mà phép đó cần là khác zero.
type cell struct {
	n      int     // count(f), count(eval), số giá trị đã cộng của sum, avg
	sum    float64 // sum, avg
	set    map[[sha256.Size]byte]struct{}
	nums   []float64 // phân vị giữ mọi giá trị, vì phân vị đúng không tính được từ tóm tắt
	values []string  // values: đã xếp theo khoá, không trùng, nhiều nhất maxValues
	more   bool      // values còn giá trị đã bỏ

	// min, max, first, last giữ giá trị được chọn; first, last chọn theo giờ rồi event_id.
	v   string
	at  time.Time
	id  string
	has bool

	// done: kho đã tính xong phép này, ready là kết quả. Ô đó không cộng thêm được; mỗi ô của bảng chỉ nhận một nhóm kho
	// (đường ngoài các đường đầu đã được kho gộp).
	done  bool
	ready []string
}

// add cộng một sự kiện vào ô của phép a, trả số byte ô giữ thêm.
func (c *cell) add(a Agg, row *Row, e *env) (grown int) {
	switch a.Fn {
	case AggCount: // số sự kiện của nhóm
	case AggCountField:
		if row.text(a.Field) != "" {
			c.n++
		}
	case AggCountIf:
		if e.eval(a.Cond, row) == trueText {
			c.n++
		}
	case AggFirst, AggLast:
		if v := row.text(a.Field); v != "" {
			x := cell{v: v, at: row.Time, id: row.Values[FieldEventID], has: true}
			if !c.has || prefers(a, &x, c) {
				grown = len(v) - len(c.v)
				c.v, c.at, c.id, c.has = x.v, x.at, x.id, true
			}
		}
	case AggDistinct, AggSum, AggAvg, AggMin, AggMax, AggValues, AggP50, AggP95, AggP99:
		// Mọi phần tử, không bỏ trùng: [5,5] có tổng 10. dc, values, min, max không đổi vì phần tử trùng.
		for _, v := range elements(row, a.Field) {
			if v != "" {
				grown += c.addValue(a, v)
			}
		}
	}
	return grown
}

// addValue cộng một giá trị khác rỗng vào ô của một phép đọc từng phần tử.
func (c *cell) addValue(a Agg, v string) (grown int) {
	switch a.Fn {
	case AggDistinct:
		// Giữ mã băm 32 byte thay cho giá trị: đếm đúng mà bộ nhớ không theo độ dài giá trị.
		sum := sha256.Sum256([]byte(v))
		if _, ok := c.set[sum]; !ok {
			if c.set == nil {
				c.set = make(map[[sha256.Size]byte]struct{})
			}
			c.set[sum] = struct{}{}
			return 2 * sha256.Size
		}
	case AggSum, AggAvg:
		if isNumber(v) {
			c.n++
			c.sum += number(v)
		}
	case AggMin, AggMax:
		if x := (cell{v: v, has: true}); !c.has || prefers(a, &x, c) {
			grown = len(v) - len(c.v)
			c.v, c.has = v, true
			return grown
		}
	case AggValues:
		return c.insert(a.Field, v)
	case AggP50, AggP95, AggP99:
		if isNumber(v) {
			c.nums = append(c.nums, number(v))
			return 8
		}
	case AggCount, AggCountField, AggCountIf, AggFirst, AggLast: // không đi đường này
	}
	return 0
}

// insert thêm v vào danh sách của values, giữ maxValues giá trị nhỏ nhất theo thứ tự khoá.
func (c *cell) insert(f Field, v string) (grown int) {
	i, found := slices.BinarySearchFunc(c.values, v, func(a, b string) int { return compareValues(f, a, b) })
	switch {
	case found:
		return 0
	case i == maxValues:
		c.more = true
		return 0
	}
	c.values = slices.Insert(c.values, i, v)
	grown = len(v) + 16
	if len(c.values) > maxValues {
		grown -= len(c.values[maxValues]) + 16
		c.values = c.values[:maxValues]
		c.more = true
	}
	return grown
}

// prefers báo giá trị của o được chọn thay giá trị đang giữ trong c, theo phép a là min, max, first hay last.
func prefers(a Agg, o, c *cell) bool {
	if a.Fn == AggMin || a.Fn == AggMax {
		order := compareValues(a.Field, o.v, c.v)
		return order < 0 && a.Fn == AggMin || order > 0 && a.Fn == AggMax
	}
	// first chọn sự kiện sớm nhất, last chọn muộn nhất; cùng giờ thì theo event_id.
	order := cmp.Or(o.at.Compare(c.at), strings.Compare(o.id, c.id))
	return order < 0 && a.Fn == AggFirst || order > 0 && a.Fn == AggLast
}

// merge cộng trạng thái của o vào c. Hai bên phải gồm những sự kiện khác nhau, như hai nhóm khác khoá của một ô
// thời gian; o không bị đổi.
func (c *cell) merge(a Agg, o *cell) {
	if o.done {
		c.done, c.ready = true, o.ready
		return
	}
	c.n += o.n
	c.sum += o.sum
	if len(o.set) > 0 && c.set == nil {
		c.set = make(map[[sha256.Size]byte]struct{}, len(o.set))
	}
	for k := range o.set {
		c.set[k] = struct{}{}
	}
	c.nums = append(c.nums, o.nums...)
	for _, v := range o.values {
		c.insert(a.Field, v)
	}
	c.more = c.more || o.more
	if o.has && (!c.has || prefers(a, o, c)) {
		c.v, c.at, c.id, c.has = o.v, o.at, o.id, true
	}
}

// result trả giá trị của phép a trên events sự kiện: một chuỗi, nhiều chuỗi với values, rỗng khi thiếu. Với phân vị nó
// xếp nums tại chỗ.
func (c *cell) result(a Agg, events uint64) []string {
	one := func(v string) []string {
		if v == "" {
			return nil
		}
		return []string{v}
	}
	if c.done {
		return c.ready
	}
	switch a.Fn {
	case AggCount:
		return []string{strconv.FormatUint(events, 10)}
	case AggCountField, AggCountIf:
		return []string{strconv.Itoa(c.n)}
	case AggDistinct:
		return []string{strconv.Itoa(len(c.set))}
	case AggSum, AggAvg:
		if c.n == 0 {
			return nil
		}
		if a.Fn == AggAvg {
			return one(formatNumber(c.sum / float64(c.n)))
		}
		return one(formatNumber(c.sum))
	case AggValues:
		return c.values
	case AggP50, AggP95, AggP99:
		if len(c.nums) == 0 {
			return nil
		}
		slices.Sort(c.nums)
		p := map[AggFn]float64{AggP50: 0.5, AggP95: 0.95, AggP99: 0.99}[a.Fn]
		// Cùng phép nhân rồi cắt cụt như quantileExact của ClickHouse.
		return one(formatNumber(c.nums[min(int(p*float64(len(c.nums))), len(c.nums)-1)]))
	case AggMin, AggMax, AggFirst, AggLast:
	}
	if !c.has {
		return nil
	}
	return []string{c.v}
}

// aggregate gom bằng Go. Trạng thái được cộng trên event_id khác nhau; quét quá ScanRows dòng, hay một lệnh trước đó đã
// bỏ bớt dòng, là lỗi: số đếm trên một phần dữ liệu là số sai (ADR-0036).
func aggregate(ctx context.Context, s Scanner, p *Plan, e *env, r TimeRange, src Sources, l Limits, buckets []time.Time, span time.Duration) (*gathered, error) {
	gather := p.Stats
	base := []Field{FieldEventID, FieldSourceID}
	for _, f := range gather.By {
		if f < FieldExtra {
			base = append(base, f)
		}
	}
	for _, a := range gather.Aggs {
		if a.Field != 0 && a.Field < NumFields {
			base = append(base, a.Field)
		}
	}
	plan := ScanPlan{
		Filter: p.Filter, Range: r, Sources: src, Max: l.ScanRows + 1, Extra: p.Extra, Fields: fieldsOf(p, base),
		Seen: p.seenLookups(), IngestBefore: p.ingestBefore,
	}
	held := &buffer{budget: bufferFactor * l.ListBytes}
	c := newCollector(gather, e, l)
	c.zone, c.span = e.zone, span
	source := &feed{ctx: ctx, s: s, plan: plan, e: e, max: l.ScanRows} // c.newest bỏ bản trùng
	var limit error
	for row := range chain(c.newest(source.rows), p.Pre, held) {
		if limit = c.add(row); limit != nil {
			break
		}
	}
	switch {
	case limit != nil:
		return nil, limit
	case source.err != nil:
		return nil, source.err
	case source.cut:
		return nil, &LimitError{Limit: LimitRows}
	case held.sortCut || held.bytesCut:
		return nil, &LimitError{Limit: LimitRows, Err: errCutBeforeStats}
	}
	out := c.gathered()
	out.buckets = buckets
	return out, nil
}
