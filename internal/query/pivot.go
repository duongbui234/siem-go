package query

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Tệp này đổi các nhóm đã gom thành bảng (LLD 08 mục 3.7): xếp thứ tự, pivot của timechart và chart, ô thời gian.

const (
	// maxBuckets là số ô thời gian tối đa của timechart.
	maxBuckets = 10_000
	// autoBuckets là số ô mà span tự chọn không vượt quá.
	autoBuckets = 100
	// otherSeries gộp các đường ngoài những đường đầu; emptySeries là đường của sự kiện không có trường đó.
	otherSeries = "khác"
	emptySeries = "(trống)"
	// maxColumnName là số byte tối đa của một tên cột lấy từ dữ liệu.
	maxColumnName = 200
)

// spanLadder là các bậc của span tự chọn, nhỏ trước.
var spanLadder = []time.Duration{
	time.Second, 10 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour,
	3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 7 * 24 * time.Hour,
}

// bucketStart trả đầu ô rộng span chứa t. Dưới một ngày cắt theo mốc Unix; từ một ngày cắt theo lịch của zone (nil là
// UTC): ô bắt đầu ở giây đầu tiên của ngày, ô bảy ngày bắt đầu thứ Hai, nên ngày đổi giờ dài 23 hay 25 giờ (ADR-0048).
func bucketStart(t time.Time, span time.Duration, zone *time.Location) time.Time {
	if span < 24*time.Hour {
		ns, step := t.UnixNano(), int64(span)
		m := ns % step
		if m < 0 {
			m += step
		}
		return time.Unix(0, ns-m).UTC()
	}
	if zone == nil {
		zone = time.UTC
	}
	y, month, day := t.In(zone).Date()
	if span == 7*24*time.Hour {
		day -= (int(time.Date(y, month, day, 12, 0, 0, 0, zone).Weekday()) + 6) % 7
	}
	return dayStart(y, month, day, zone)
}

// dayStart trả giây đầu tiên của ngày y-month-day ở zone; day ngoài tháng được chuẩn hoá như time.Date. Thường đó là
// 00:00. Ngày đổi giờ lúc nửa đêm thì khác, và time.Date không hứa chọn gì: 00:00 không tồn tại thì ngày bắt đầu ở lúc
// đồng hồ nhảy; 00:00 có hai lần thì là lần đầu. Chọn sai là một ô nhận cả sự kiện của ngày trước.
func dayStart(y int, month time.Month, day int, zone *time.Location) time.Time {
	wall := time.Date(y, month, day, 0, 0, 0, 0, time.UTC) // 00:00 như ghi trên đồng hồ
	t := time.Date(y, month, day, 0, 0, 0, 0, zone)
	start, end := t.ZoneBounds()
	if ty, tm, td := t.Date(); time.Date(ty, tm, td, 0, 0, 0, 0, time.UTC).Before(wall) {
		return end // time.Date lùi về hôm trước: 00:00 rơi vào khoảng đồng hồ nhảy qua
	}
	if start.IsZero() {
		return t
	}
	_, offset := start.Add(-time.Second).Zone()
	if earlier := wall.Add(-time.Duration(offset) * time.Second).In(zone); earlier.Before(start) {
		return earlier // 00:00 đã tới một lần trước khi đồng hồ lùi
	}
	return t
}

// nextBucket trả đầu ô kế sau đầu ô t. Theo lịch của zone khi ô từ một ngày.
func nextBucket(t time.Time, span time.Duration, zone *time.Location) time.Time {
	if span < 24*time.Hour {
		return t.Add(span)
	}
	if zone == nil {
		zone = time.UTC
	}
	y, month, day := t.In(zone).Date()
	// Có nơi từng bỏ nguyên một ngày: ngày đó và ngày sau bắt đầu cùng một giây, nên đi tới khi vượt t.
	for days := int(span / (24 * time.Hour)); ; days++ {
		if next := dayStart(y, month, day+days, zone); next.After(t) {
			return next
		}
	}
}

// timeBuckets trả các ô của timechart trên khoảng r, cùng span đã dùng: span = 0 thì lấy bậc nhỏ nhất cho không quá
// autoBuckets ô. Quá maxBuckets ô là lỗi, biết được trước khi đọc dòng nào.
func timeBuckets(span time.Duration, r TimeRange, zone *time.Location) ([]time.Time, time.Duration, error) {
	list := func(span time.Duration, limit int) ([]time.Time, bool) {
		var out []time.Time
		for t := bucketStart(r.From, span, zone); t.Before(r.To); t = nextBucket(t, span, zone) {
			if len(out) == limit {
				return nil, false
			}
			out = append(out, t)
		}
		return out, true
	}
	if span == 0 {
		for _, s := range spanLadder {
			if out, ok := list(s, autoBuckets); ok {
				return out, s, nil
			}
		}
		span = spanLadder[len(spanLadder)-1]
	}
	out, ok := list(span, maxBuckets)
	if !ok {
		return nil, 0, &LimitError{Limit: LimitBuckets}
	}
	return out, span, nil
}

// apply ghi đầu ô chứa giá trị của Source vào cột của bin. Giá trị không phải số thì cột thiếu.
func (x *Bin) apply(r *Row) {
	if x.Source == FieldTime {
		r.set(x.Field, bucketStart(r.Time, x.Span, r.environment().zone).UTC().Format(timeLayout))
		return
	}
	v := r.text(x.Source)
	if !isNumber(v) {
		r.set(x.Field, "")
		return
	}
	r.set(x.Field, formatNumber(math.Floor(number(v)/x.Width)*x.Width))
}

// tableRow là một dòng của kết quả sau gom, chưa qua where và lệnh sau.
type tableRow struct {
	row    *Row
	events uint64
}

// merged là trạng thái cộng dồn của một ô trong bảng pivot.
type merged struct {
	cells    []cell
	evidence Evidence
}

// add cộng nhóm g vào ô. Các nhóm cộng vào một ô phải gồm những sự kiện khác nhau.
func (m *merged) add(aggs []Agg, g *group) {
	if m.cells == nil {
		m.cells = make([]cell, len(aggs))
	}
	for i, a := range aggs {
		m.cells[i].merge(a, &g.cells[i])
	}
	e, o := &m.evidence, g.evidence
	if e.Events == 0 || o.First.Before(e.First) {
		e.First = o.First
	}
	if e.Events == 0 || o.Last.After(e.Last) {
		e.Last = o.Last
	}
	e.Events += o.Events
	for _, s := range o.Sources {
		if i, found := slices.BinarySearch(e.Sources, s); !found {
			e.Sources = slices.Insert(e.Sources, i, s)
		}
	}
}

// value trả chữ của phép đầu tiên trong ô; ô không có sự kiện nào thì phép đếm ra "0", phép khác thiếu.
func (m *merged) value(a Agg) []string {
	if m.evidence.Events == 0 {
		if a.Fn.counting() {
			return []string{"0"}
		}
		return nil
	}
	return m.cells[0].result(a, m.evidence.Events)
}

// pivotBuilder dựng các dòng của kết quả từ các nhóm. Dùng cho một lần chạy.
type pivotBuilder struct {
	p    *Plan
	s    *Stats
	e    *env
	more bool // một ô values đã bỏ bớt giá trị
}

// newRow dựng một dòng trống mang bằng chứng ev.
func (b *pivotBuilder) newRow(ev Evidence) *Row {
	row := &Row{env: b.e}
	if len(b.p.Extra) > 0 {
		row.extra = make([][]string, len(b.p.Extra))
	}
	// Kho được trả nguồn không theo thứ tự; nhóm rỗng không có giờ đầu, giờ cuối.
	slices.Sort(ev.Sources)
	if ev.Events == 0 {
		ev = Evidence{}
	}
	row.ev = &ev
	return row
}

// assign đặt giá trị của một phép vào ô f của dòng; nhiều giá trị thành một trường danh sách.
func (b *pivotBuilder) assign(row *Row, f Field, values []string) {
	switch {
	case len(values) == 0:
		row.put(f, "")
	case f >= FieldExtra:
		row.extra[f-FieldExtra] = values
	default:
		row.put(f, values[0])
	}
}

// flat trả dòng của một bảng không pivot: mỗi nhóm một dòng, hay một dòng mỗi ô thời gian của timechart không "by".
func (b *pivotBuilder) flat(g *gathered) []tableRow {
	s := b.s
	groups := g.groups
	if s.Cmd == GatherTimechart {
		byBucket := make(map[int64]*group, len(groups))
		for _, x := range groups {
			byBucket[x.bucket] = x
		}
		out := make([]tableRow, len(g.buckets))
		for i, t := range g.buckets {
			m := merged{}
			if x := byBucket[t.UnixNano()]; x != nil {
				m.add(s.Aggs, x)
			}
			row := b.newRow(m.evidence)
			row.set(s.TimeOut, t.UTC().Format(timeLayout))
			b.assign(row, s.Aggs[0].Out, m.value(s.Aggs[0]))
			out[i] = tableRow{row, m.evidence.Events}
		}
		return out
	}
	// Không có by thì luôn ra một dòng, kể cả khi không đếm được gì.
	if len(s.Keys()) == 0 && len(groups) == 0 {
		groups = []*group{{cells: make([]cell, len(s.Aggs))}}
	}
	out := make([]tableRow, len(groups))
	for i, x := range groups {
		row := b.newRow(x.evidence)
		for j, f := range s.Keys() {
			row.put(f, x.by[j])
		}
		for j, a := range s.Aggs {
			values := x.cells[j].result(a, x.evidence.Events)
			b.more = b.more || x.cells[j].more
			b.assign(row, a.Out, values)
		}
		if s.Cmd == GatherTop || s.Cmd == GatherRare {
			var by string
			if len(s.By) == 2 {
				by = x.by[0]
			}
			percent := float64(x.evidence.Events) * 100 / float64(g.totals[by])
			b.assign(row, s.PercentOut, []string{formatNumber(math.Round(percent*100) / 100)})
		}
		out[i] = tableRow{row, x.evidence.Events}
	}
	return out
}

// order xếp các dòng của bảng không pivot theo thứ tự mặc định của lệnh. top, rare còn cắt N dòng mỗi nhóm "by".
func (b *pivotBuilder) order(rows []tableRow) []tableRow {
	s := b.s
	keys := s.Keys()
	byKeys := func(x, y tableRow, from, to int) int {
		for _, f := range keys[from:to] {
			if c := compareValues(f, x.row.text(f), y.row.text(f)); c != 0 {
				return c
			}
		}
		return 0
	}
	switch s.Cmd {
	case GatherTop, GatherRare:
		slices.SortFunc(rows, func(x, y tableRow) int {
			count := cmp.Compare(y.events, x.events)
			if s.Cmd == GatherRare {
				count = -count
			}
			g := len(keys) - 1
			return cmp.Or(byKeys(x, y, 0, g), count, byKeys(x, y, g, len(keys)))
		})
		var kept []tableRow
		n := 0
		for i, r := range rows {
			if i == 0 || byKeys(rows[i-1], r, 0, len(keys)-1) != 0 {
				n = 0
			}
			if n++; n <= s.Limit {
				kept = append(kept, r)
			}
		}
		return kept
	case GatherChart:
		slices.SortFunc(rows, func(x, y tableRow) int {
			return cmp.Or(cmp.Compare(y.events, x.events), byKeys(x, y, 0, len(keys)))
		})
	case GatherStats:
		// Phép đầu tiên, lớn trước, như "sort -phép"; bằng nhau thì theo các trường by.
		first := []SortKey{{Field: s.Aggs[0].Out, Desc: true}}
		for _, r := range rows {
			r.row.keys = []sortKey{keyOf(first[0].Field, r.row)}
		}
		slices.SortFunc(rows, func(x, y tableRow) int {
			return cmp.Or(compareKeys(first, x.row, y.row), byKeys(x, y, 0, len(keys)))
		})
	case GatherTimechart: // đã theo thời gian
	}
	return rows
}

// seriesColumns đặt tên cột cho các đường từ giá trị của dữ liệu: byte lạ thay bằng ký tự thay thế, cắt độ dài, và
// đường trùng tên cột đã có thêm " (2)". Tên đi vào kết quả cất ở PostgreSQL, nơi NUL và byte không phải UTF-8 không
// được nhận.
func seriesColumns(taken []string, values []string) []string {
	used := make(map[string]bool, len(taken)+len(values))
	for _, t := range taken {
		used[t] = true
	}
	out := make([]string, len(values))
	for i, v := range values {
		name := strings.ReplaceAll(strings.ToValidUTF8(v, "�"), "\x00", "�")
		if len(name) > maxColumnName {
			cut := maxColumnName
			for cut > 0 && !utf8.RuneStart(name[cut]) {
				cut--
			}
			name = name[:cut]
		}
		unique := name
		for n := 2; used[unique]; n++ {
			unique = name + " (" + strconv.Itoa(n) + ")"
		}
		used[unique] = true
		out[i] = unique
	}
	return out
}

// pivot dựng bảng của timechart hay chart có đường: mỗi ô thời gian (hay giá trị của over) một dòng, mỗi đường một cột.
// Giữ Limit đường nhiều sự kiện nhất, còn lại gộp vào "khác", tính cùng phép trên đúng những sự kiện của chúng. Kho gom
// hộ thì nó đã gộp "khác" sẵn.
func (b *pivotBuilder) pivot(g *gathered, seriesField Field) ([]tableRow, []string) {
	s, a := b.s, b.s.Aggs[0]
	// Mỗi nhóm gồm những sự kiện có đúng một bộ phần tử, nên các nhóm không chung sự kiện nào.
	total := make(map[string]uint64)
	for _, x := range g.groups { // nhóm "khác" kho đã gộp không mang đường nào
		for _, v := range x.series {
			total[v] += x.evidence.Events
		}
	}
	values := make([]string, 0, len(total))
	for v := range total {
		values = append(values, v)
	}
	slices.SortFunc(values, func(x, y string) int {
		return cmp.Or(cmp.Compare(total[y], total[x]), compareValues(seriesField, x, y))
	})
	others := len(values) > s.Limit || slices.ContainsFunc(g.groups, func(x *group) bool { return x.other })
	values = values[:min(len(values), s.Limit)]
	column := make(map[string]int, len(values))
	labels := make([]string, len(values))
	for i, v := range values {
		column[v], labels[i] = i, cmp.Or(v, emptySeries)
	}
	width := len(values)
	if others {
		labels = append(labels, otherSeries)
		width++
	}

	// Khoá dòng: ô thời gian của timechart, giá trị over của chart.
	type line struct {
		bucket int64
		over   string
		cells  []merged
		all    merged
	}
	index := make(map[string]*line)
	var lines []*line
	newLine := func(bucket int64, over string) *line {
		l := &line{bucket: bucket, over: over, cells: make([]merged, width)}
		index[strconv.FormatInt(bucket, 10)+"/"+over] = l
		lines = append(lines, l)
		return l
	}
	for _, t := range g.buckets { // mọi ô thời gian hiện, kể cả ô trống
		newLine(t.UnixNano(), "")
	}
	for _, x := range g.groups {
		var over string
		if s.Cmd == GatherChart {
			over = x.by[0]
		}
		l := index[strconv.FormatInt(x.bucket, 10)+"/"+over]
		if l == nil {
			l = newLine(x.bucket, over)
		}
		other := x.other
		for _, v := range x.series {
			if i, ok := column[v]; ok {
				l.cells[i].add(s.Aggs, x)
			} else {
				other = true
			}
		}
		if other {
			l.cells[width-1].add(s.Aggs, x)
		}
		l.all.add(s.Aggs, x)
	}

	var taken []string
	for _, c := range b.p.cols {
		taken = append(taken, c.name)
	}
	columns := seriesColumns(taken, labels)
	out := make([]tableRow, len(lines))
	for i, l := range lines {
		row := b.newRow(l.all.evidence)
		if s.Cmd == GatherChart {
			row.put(s.By[0], l.over)
		} else {
			row.set(s.TimeOut, time.Unix(0, l.bucket).UTC().Format(timeLayout))
		}
		row.pivot = make([]string, width)
		for j := range width {
			row.pivot[j] = strings.Join(l.cells[j].value(a), ",")
			b.more = b.more || (l.cells[j].cells != nil && l.cells[j].cells[0].more)
		}
		out[i] = tableRow{row, l.all.evidence.Events}
	}
	return out, columns
}

// ranking báo lệnh đứng sau gom cần cả tập kết quả: trên một kết quả đã bị cắt thì nó cho câu trả lời sai.
func ranking(stages []Stage) bool {
	return slices.ContainsFunc(stages, func(s Stage) bool {
		switch s.(type) {
		case *Sort, *Head, *Tail:
			return true
		}
		return false
	})
}

// finish làm phần chung của hai đường: cắt trần nhóm, đổi nhóm thành dòng và xếp, rồi chạy where và các lệnh sau gom.
// Cắt trước where để hai đường giữ cùng tập nhóm.
func finish(p *Plan, e *env, g *gathered, l Limits, path string) (Table, error) {
	s := p.Stats
	// Kho (và luật) đưa lên mọi nhóm hay nhiều hơn trần: cắt theo đúng chính sách của đường Go.
	if len(g.groups) > l.Groups {
		slices.SortFunc(g.groups, func(a, b *group) int {
			if l.LargestGroups {
				if c := cmp.Compare(b.evidence.Events, a.evidence.Events); c != 0 {
					return c
				}
			}
			return s.compareGroups(a, b)
		})
		g.groups, g.cut = g.groups[:l.Groups], true
	}
	series, hasSeries := s.SeriesField()
	// Xếp hạng và pivot trên tập nhóm bị cắt cho số sai, không chỉ thiếu.
	if g.cut && (s.Cmd != GatherStats || ranking(p.Post)) {
		return Table{}, &LimitError{Limit: LimitGroups}
	}
	b := &pivotBuilder{p: p, s: s, e: e}
	var rows []tableRow
	var columns []string
	if hasSeries {
		rows, columns = b.pivot(g, series)
		if s.Cmd == GatherChart {
			rows = b.order(rows)
		}
	} else {
		rows = b.order(b.flat(g))
	}
	if b.more && ranking(p.Post) {
		return Table{}, &LimitError{Limit: LimitGroups}
	}
	t := Table{Path: path}
	for _, c := range p.cols {
		t.Columns = append(t.Columns, c.name)
	}
	t.Columns = append(t.Columns, columns...)
	if g.cut {
		t.cut(FlagGroups)
	}
	if b.more {
		t.cut(FlagValues)
	}
	// Mỗi dòng mang bằng chứng của nó, theo thứ tự vừa xếp: đó là thứ tự mặc định sau gom.
	in := func(yield func(*Row) bool) {
		for i, r := range rows {
			r.row.seq = i
			if match(p.Having, r.row) && !yield(r.row) {
				return
			}
		}
	}
	held := &buffer{budget: bufferFactor * l.ListBytes}
	for row := range chain(in, p.Post, held) {
		out := make([]string, len(p.cols), len(t.Columns))
		for i, c := range p.cols {
			out[i] = row.text(c.f)
		}
		out = append(out, row.pivot...)
		t.Rows = append(t.Rows, out)
		t.Evidence = append(t.Evidence, *row.ev)
	}
	t.flagBuffer(held)
	return t, nil
}
