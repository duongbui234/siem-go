//go:build integration

package storage_test

import (
	"cmp"
	"errors"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery/chtest"
)

// Bài so hai đường cho cả ngôn ngữ (LLD 08 mục 9, bài thoát số 3 của giai đoạn 3A): câu ngẫu nhiên ghép từ mọi lệnh
// và mọi hàm. Đáp án chuẩn là query.Run trên kho trong bộ nhớ, đưa mọi dòng và không làm hộ gì; đường kia đọc
// ClickHouse, nơi điều kiện được đẩy, câu được xếp và gom. Kho làm sai ở đâu cũng thành hai bảng khác nhau.
//
// Câu không ghép được theo cú pháp thì Compile từ chối và bài bỏ qua; đếm theo lệnh và theo hàm ở cuối giữ cho bộ sinh
// không lặng lẽ thôi sinh một thứ nào đó.

// pipeline sinh một câu nhiều lệnh, nhớ các cột còn đọc được để lệnh sau gọi đúng tên.
type pipeline struct {
	generator
	cols    []string
	hasTime bool // "time" còn đọc được trong biểu thức
	named   int  // số tên mới đã đặt
	used    map[string]bool
}

// fresh đặt một tên cột chưa có trong câu.
func (p *pipeline) fresh(prefix string) string {
	p.named++
	return prefix + strconv.Itoa(p.named)
}

// ref chọn một cột còn đọc được.
func (p *pipeline) ref() string {
	if p.hasTime && p.IntN(12) == 0 {
		return "time"
	}
	if len(p.cols) == 0 {
		return "count"
	}
	return pick(p.Rand, p.cols)
}

// moment là tham số giờ của một hàm.
func (p *pipeline) moment() string {
	if p.hasTime && p.IntN(3) != 0 {
		return "time"
	}
	return "now()"
}

// literal là một hằng chữ hay số.
func (p *pipeline) literal() string {
	if p.IntN(2) == 0 {
		return pick(p.Rand, []string{"0", "1", "2", "7", "22", "1024", "-1", "0.5", "100", "3002"})
	}
	return quote(pick(p.Rand, []string{"", "root", "Root", "admin", "007", "7", "10.0.0.7", "45.9.1.2", "a.b.c", "aGVsbG8=", "%41b", "www.evil.example.co.uk", "o", "Đặng"}))
}

// value là một biểu thức cho một giá trị, lồng tối đa depth.
func (p *pipeline) value(depth int) string {
	switch n := p.IntN(10); {
	case n < 4 || depth == 0:
		return p.ref()
	case n == 4:
		return p.literal()
	case n == 5:
		return "(" + p.value(0) + " " + pick(p.Rand, []string{"+", "-", "*", "/", "%"}) + " " + p.value(0) + ")"
	}
	return p.call(depth - 1)
}

// functionCalls viết tham số của một lời gọi cho mỗi hàm của ngôn ngữ; bài kiểm rằng không hàm nào của query.Functions
// thiếu ở đây. Gán trong init vì các mục gọi ngược lại call, mà call đọc chính bảng này.
var functionCalls map[string]func(p *pipeline, d int) []string

// init dựng functionCalls.
func init() { //nolint:gochecknoinits // bảng tự tham chiếu của test, không gán được ở khai báo
	functionCalls = map[string]func(p *pipeline, d int) []string{
		"if": func(p *pipeline, d int) []string { return []string{p.cond(d), p.value(d), p.value(d)} },
		"case": func(p *pipeline, d int) []string {
			args := []string{p.cond(d), p.value(d)}
			if p.IntN(2) == 0 {
				args = append(args, p.cond(d), p.value(d))
			}
			if p.IntN(2) == 0 {
				args = append(args, p.value(d))
			}
			return args
		},
		"coalesce":      func(p *pipeline, d int) []string { return []string{p.value(d), p.value(d)} },
		"isnull":        one,
		"tonumber":      one,
		"tostring":      one,
		"lower":         one,
		"upper":         one,
		"len":           one,
		"trim":          one,
		"entropy":       one,
		"base64_decode": one,
		"url_decode":    one,
		"root_domain":   one,
		"is_private_ip": one,
		"substr": func(p *pipeline, d int) []string {
			args := []string{p.value(d), strconv.Itoa(p.IntN(7) - 3)}
			if p.IntN(2) == 0 {
				args = append(args, strconv.Itoa(p.IntN(4)))
			}
			return args
		},
		"replace": func(p *pipeline, d int) []string { return []string{p.value(d), `"o"`, `"0"`} },
		"split":   func(p *pipeline, d int) []string { return []string{p.value(d), `"."`, strconv.Itoa(p.IntN(5) - 2)} },
		"concat":  func(p *pipeline, d int) []string { return []string{p.value(d), p.value(d)} },
		"match":   func(p *pipeline, d int) []string { return []string{p.value(d), `"r.*t"`} },
		"regex_extract": func(p *pipeline, d int) []string {
			return []string{p.value(d), pick(p.Rand, []string{`"(o+)"`, `"[0-9]+"`, `"(a)(d)"`})}
		},
		"regex_replace": func(p *pipeline, d int) []string { return []string{p.value(d), `"(o+)"`, `"[$1]"`} },
		"cidr_match":    func(p *pipeline, d int) []string { return []string{`"10.0.0.0/8"`, p.value(d)} },
		"now":           func(*pipeline, int) []string { return nil },
		"strftime":      func(p *pipeline, _ int) []string { return []string{p.moment(), `"%Y-%m-%d %H:%M:%S %j %a %%"`} },
		"hour":          func(p *pipeline, _ int) []string { return []string{p.moment()} },
		"weekday":       func(p *pipeline, _ int) []string { return []string{p.moment()} },
		"date_diff": func(p *pipeline, _ int) []string {
			return []string{pick(p.Rand, []string{`"second"`, `"minute"`, `"hour"`, `"day"`}), p.moment(), "now()"}
		},
		"round": func(p *pipeline, d int) []string { return []string{p.value(d), strconv.Itoa(p.IntN(3))} },
		"floor": one,
		"abs":   one,
	}
}

// one là tham số của hàm nhận một giá trị.
func one(p *pipeline, d int) []string { return []string{p.value(d)} }

// call viết một lời gọi hàm ngẫu nhiên.
func (p *pipeline) call(depth int) string {
	names := slices.Sorted(maps.Keys(functionCalls))
	name := pick(p.Rand, names)
	p.used["fn:"+name] = true
	return name + "(" + strings.Join(functionCalls[name](p, depth), ", ") + ")"
}

// cond là một điều kiện cho where, if, case và count(eval(…)).
func (p *pipeline) cond(depth int) string {
	switch n := p.IntN(10); {
	case n == 0 && depth > 0:
		return "(" + p.cond(depth-1) + pick(p.Rand, []string{" AND ", " OR "}) + p.cond(depth-1) + ")"
	case n == 1 && depth > 0:
		return "NOT (" + p.cond(depth-1) + ")"
	case n == 2:
		name := pick(p.Rand, []string{"isnull", "match", "cidr_match", "is_private_ip"})
		p.used["fn:"+name] = true
		return name + "(" + strings.Join(functionCalls[name](p, 0), ", ") + ")"
	case n < 6:
		return p.simpleCond(1)
	}
	return p.value(min(depth, 1)) + pick(p.Rand, []string{"=", "!=", ">", "<="}) + p.literal()
}

// simpleCond là một điều kiện mà kho đếm hộ được khi cột còn là cột của bảng: so cột số với số, cột chữ với chữ.
func (p *pipeline) simpleCond(depth int) string {
	if depth > 0 && p.IntN(3) == 0 {
		joined := "(" + p.simpleCond(depth-1) + pick(p.Rand, []string{" AND ", " OR "}) + p.simpleCond(depth-1) + ")"
		if p.IntN(3) == 0 {
			return "NOT " + joined
		}
		return joined
	}
	return pick(p.Rand, []string{
		"status_id=2", "status_id!=1", "severity_id>=4", "src_endpoint.port<1024", "src_endpoint.port!=22",
		"original_size>100", "class_uid=3002", "type_uid<300202", `user.name="root"`, `user.name!="Đặng"`,
		`source_id="bastion"`, `device.hostname!=""`, `process.name="sshd"`,
	})
}

// Cột của bảng mà bộ sinh ưu tiên, để nhiều câu gom nằm trong phần kho làm được.
var (
	storedKeys = []string{
		"user.name", "source_id", "src_endpoint.ip", "dst_endpoint.ip", "src_endpoint.port", "status_id", "class_uid",
		"original_size", "device.hostname", "process.name", "parser", "severity_id", "type_uid", "event_id", "raw_data",
	}
	storedNumbers = []string{"src_endpoint.port", "dst_endpoint.port", "original_size", "status_id", "severity_id", "activity_id"}
)

// column chọn một cột cho lệnh gom: khi các cột còn là của sự kiện thì thường là cột của bảng.
func (p *pipeline) column(prefer []string) string {
	if p.IntN(5) != 0 {
		var there []string
		for _, c := range prefer {
			if slices.Contains(p.cols, c) {
				there = append(there, c)
			}
		}
		if len(there) > 0 {
			return pick(p.Rand, there)
		}
	}
	if len(p.cols) == 0 {
		return "count"
	}
	return pick(p.Rand, p.cols)
}

// columns chọn từ lo tới hi cột khác nhau.
func (p *pipeline) columns(prefer []string, lo, hi int) []string {
	var out []string
	for range lo + p.IntN(hi-lo+1) {
		if c := p.column(prefer); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// stage viết một lệnh trên từng dòng và cập nhật các cột. sortAll: false khi "sort" không được xếp theo giờ, parser,
// parse_error — xem chỗ gọi.
func (p *pipeline) stage(name string, sortAll bool) string {
	p.used["cmd:"+name] = true
	switch name {
	case "eval":
		col := p.fresh("x")
		text := "eval " + col + "=" + p.value(2)
		p.cols = append(p.cols, col)
		return text
	case "where":
		return "where " + p.cond(2)
	case "rex":
		col := p.fresh("r")
		source := pick(p.Rand, []string{"raw_data", "user.name", "process.cmd_line"})
		p.cols = append(p.cols, col)
		return `rex field=` + source + ` "(?P<` + col + `>[a-z0-9]+)"`
	case "sort":
		var keys []string
		for _, c := range p.columns(storedKeys, 1, 2) {
			if !sortAll && (c == "time" || c == "parser" || c == "parse_error") {
				c = "user.name"
			}
			keys = append(keys, pick(p.Rand, []string{"", "-"})+c)
		}
		if sortAll && p.hasTime && p.IntN(4) == 0 {
			keys = append(keys, "-time")
		}
		return "sort " + pick(p.Rand, []string{"", "", "3 ", "20 "}) + strings.Join(keys, ", ")
	case "head", "tail":
		return name + " " + strconv.Itoa(1+p.IntN(30))
	case "dedup":
		return "dedup " + strings.Join(p.columns(storedKeys, 1, 2), ", ")
	case "bin":
		if p.hasTime && p.IntN(2) == 0 {
			p.hasTime = false // "time" từ đây là chữ đầu ô
			p.cols = append(p.cols, "time")
			return "bin span=" + pick(p.Rand, []string{"1s", "90s", "5m", "1h", "1d", "7d"}) + " time"
		}
		return "bin span=" + pick(p.Rand, []string{"1", "10", "100", "1000", "0.5"}) + " " + p.column(storedNumbers)
	case "table", "fields":
		p.cols = p.columns(storedKeys, 2, 6)
		p.hasTime = slices.Contains(p.cols, "time")
		return name + " " + strings.Join(p.cols, ", ")
	case "rename":
		if len(p.cols) == 0 {
			return "where true"
		}
		i := p.IntN(len(p.cols))
		col := p.fresh("z")
		text := "rename " + p.cols[i] + " as " + col
		p.cols = slices.Clone(p.cols)
		p.cols[i] = col
		return text
	}
	panic("lệnh lạ: " + name)
}

// aggregation viết một phép gộp.
func (p *pipeline) aggregation() string {
	switch p.IntN(9) {
	case 0:
		return pick(p.Rand, []string{"count", "count()"})
	case 1:
		return "count(" + p.column(storedKeys) + ")"
	case 2:
		if p.IntN(4) == 0 {
			return "count(eval(" + p.cond(2) + "))"
		}
		return "count(eval(" + p.simpleCond(2) + "))"
	case 3:
		return "dc(" + p.column(storedKeys) + ")"
	case 4:
		return pick(p.Rand, []string{"sum", "avg"}) + "(" + p.column(storedNumbers) + ")"
	case 5:
		return pick(p.Rand, []string{"min", "max"}) + "(" + p.column(storedKeys) + ")"
	case 6:
		return pick(p.Rand, []string{"first", "last"}) + "(" + p.column(storedKeys) + ")"
	case 7:
		return pick(p.Rand, []string{"p50", "p95", "p99"}) + "(" + p.column(storedNumbers) + ")"
	}
	return "values(" + p.column(storedKeys) + ")"
}

// gather viết một lệnh gom và đặt lại các cột còn đọc được.
func (p *pipeline) gather() string {
	name := pick(p.Rand, []string{"stats", "stats", "stats", "top", "rare", "timechart", "chart"})
	p.used["cmd:"+name] = true
	defer func() { p.hasTime = false }()
	switch name {
	case "stats":
		var aggs, cols []string
		for range 1 + p.IntN(3) {
			as := p.fresh("a")
			aggs = append(aggs, p.aggregation()+" as "+as)
			cols = append(cols, as)
		}
		text := "stats " + strings.Join(aggs, ", ")
		if by := p.columns(storedKeys, 0, 3); len(by) > 0 {
			text += " by " + strings.Join(by, ", ")
			cols = append(by, cols...)
		}
		p.cols = cols
		return text
	case "top", "rare":
		text := name + " " + pick(p.Rand, []string{"", "1 ", "3 ", "50 "})
		by := p.columns(storedKeys, 1, 2)
		text += by[0]
		if len(by) == 2 {
			text += " by " + by[1]
		}
		by = append(by, "count", "percent")
		p.cols = by
		return text
	case "timechart":
		text := "timechart " + pick(p.Rand, []string{"", "span=1s ", "span=90s ", "span=10m ", "span=1h ", "span=1d ", "span=7d "})
		as := p.fresh("a")
		text += p.aggregation() + " as " + as
		if p.IntN(2) == 0 {
			text += " by " + p.column(storedKeys) + pick(p.Rand, []string{"", " limit=1", " limit=3"})
			p.cols = []string{"time"}
		} else {
			p.cols = []string{"time", as}
		}
		return text
	}
	as := p.fresh("a")
	over := p.column(storedKeys)
	text := "chart " + p.aggregation() + " as " + as + " over " + over
	p.cols = []string{over, as}
	if by := p.column(storedKeys); p.IntN(2) == 0 && by != over {
		text += " by " + by
		p.cols = []string{over}
	}
	return text
}

// allQuery sinh một câu: bộ lọc, vài lệnh trên từng dòng, có khi một lệnh gom và vài lệnh sau nó.
func (g generator) allQuery() (string, *pipeline) {
	p := &pipeline{generator: g, hasTime: true, used: map[string]bool{}}
	for _, f := range query.Fields() {
		p.cols = append(p.cols, f.String())
	}
	p.cols = append(p.cols, "unmapped.tags", "unmapped.sig")
	src := "*"
	if p.IntN(2) == 0 {
		src = p.filterTree(1)
	}
	gathers := p.IntN(3) != 0
	rowStages := []string{"eval", "where", "rex", "sort", "head", "tail", "dedup", "bin", "table", "fields", "rename"}
	// Nửa số câu không có lệnh nào trước lệnh gom, để kho được gom.
	if !gathers || p.IntN(2) == 0 {
		for range p.IntN(3) + 1 {
			// Câu danh sách được kho xếp hộ, và bản được giữ của một sự kiện trùng là bản đứng đầu theo khoá xếp chứ
			// không phải bản mới nhất (TD-51). Các bản trong dữ liệu này khác nhau ở giờ, parser, parse_error, nên câu
			// không gom không xếp theo ba khoá đó.
			src += " | " + p.stage(pick(p.Rand, rowStages), gathers)
		}
	}
	if gathers {
		src += " | " + p.gather()
		if p.IntN(2) == 0 {
			for range p.IntN(2) + 1 {
				post := []string{"eval", "where", "sort", "head", "tail", "dedup", "table", "fields", "rename"}
				src += " | " + p.stage(pick(p.Rand, post), true)
			}
		}
	}
	return src, p
}

// sameValue so hai ô: bằng nhau, hay là hai số thực lệch không quá 1e-9 tương đối. Số nguyên (count, dc, phân vị của số
// nguyên) phải bằng nhau từng chữ.
func sameValue(a, b string) bool {
	if a == b {
		return true
	}
	if !strings.Contains(a, ".") && !strings.Contains(b, ".") {
		return false
	}
	x, errX := strconv.ParseFloat(a, 64)
	y, errY := strconv.ParseFloat(b, 64)
	return errX == nil && errY == nil && math.Abs(x-y) <= 1e-9*max(math.Abs(x), math.Abs(y))
}

// limitOf trả trần mà err báo, "" khi err không phải lỗi trần.
func limitOf(err error) string {
	if e, ok := errors.AsType[*query.LimitError](err); ok {
		return e.Limit
	}
	return ""
}

// 10.000 câu ngẫu nhiên trên mọi lệnh và mọi hàm: hai đường ra cùng một bảng, hay cùng một trần (INV-08).
func TestTwoPaths_AllCommands_INV08(t *testing.T) {
	t.Parallel()
	seed := envUint(t, "SIEM_TWOPATHS_SEED", rand.Uint64()) //nolint:gosec // G404: dữ liệu test, cần chạy lại được
	queries := envUint(t, "SIEM_TWOPATHS_QUERIES", 10_000)
	t.Logf("chạy lại đúng lượt này: SIEM_TWOPATHS_SEED=%d SIEM_TWOPATHS_QUERIES=%d", seed, queries)
	for _, f := range query.Functions() {
		if functionCalls[f.Name] == nil {
			t.Fatalf("bộ sinh chưa viết lời gọi cho hàm %s", f.Name)
		}
	}

	rows := genFilterEvents(rand.New(rand.NewPCG(seed, 0)), 300) //nolint:gosec // G404: như trên
	db := chtest.Database(t)
	insertRows(t, db, rows)
	events := reader(t, chtest.Config(db, "siem_reader"))
	ids := make([]string, len(rows))
	for i := range rows {
		ids[i] = rows[i].Values[query.FieldEventID]
	}
	var zones []*time.Location
	for _, name := range []string{"UTC", "Asia/Ho_Chi_Minh", "America/Havana", "Australia/Lord_Howe"} {
		z, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		zones = append(zones, z)
	}

	var (
		failed, compiled atomic.Uint64
		mu               sync.Mutex
		seen             = map[string]int{} // lệnh, hàm, và đường của từng lệnh gom, trong các câu biên dịch được
		wg               sync.WaitGroup
		next             = make(chan uint64)
	)
	check := func(i uint64) {
		g := generator{Rand: rand.New(rand.NewPCG(seed, i+1)), ids: ids} //nolint:gosec // G404: như trên
		src, pl := g.allQuery()
		tr := g.timeRange()
		limits := query.DefaultLimits()
		limits.ListRows = pick(g.Rand, []int{1, 7, 100})
		if g.IntN(8) == 0 {
			limits.Groups = pick(g.Rand, []int{1, 3, 10})
		}
		zone := pick(g.Rand, zones)
		plan, err := query.Compile(src)
		if err != nil {
			return // bộ sinh ghép được cả câu mà Compile từ chối
		}
		compiled.Add(1)
		plan = plan.At(base.Add(2*time.Hour), zone)
		fail := func(format string, args ...any) {
			failed.Add(1)
			t.Errorf("câu %d (SIEM_TWOPATHS_SEED=%d): %q\nkhoảng %s .. %s, ListRows %d, Groups %d, múi %s\n"+format,
				append([]any{i, seed, src, tr.From.Format(time.RFC3339Nano), tr.To.Format(time.RFC3339Nano), limits.ListRows, limits.Groups, zone}, args...)...)
		}
		reference := query.Store{Scanner: memory(rows)}
		want, wantErr := query.Run(t.Context(), reference, plan, tr, query.AllSources(), limits)
		got, gotErr := query.Run(t.Context(), query.Store{Scanner: events, Aggregator: events}, plan, tr, query.AllSources(), limits)
		// Kho gộp các đường và cắt top, rare ngay tại chỗ, nên nó trả lời được câu mà đường Go bỏ vì quá trần nhóm. Số
		// nó trả phải đúng như Go tính khi không bị trần đó.
		if gotErr == nil && got.Path == query.PathClickHouse && limitOf(wantErr) == query.LimitGroups {
			wide := limits
			wide.Groups = query.DefaultLimits().Groups
			want, wantErr = query.Run(t.Context(), reference, plan, tr, query.AllSources(), wide)
		}
		if wantErr != nil || gotErr != nil {
			if limitOf(wantErr) == "" || limitOf(wantErr) != limitOf(gotErr) {
				fail("chuẩn: %v\nkho: %v", wantErr, gotErr)
			}
			return
		}
		path := got.Path
		got.Path = want.Path
		if diff := gocmp.Diff(want, got, gocmp.Comparer(sameValue)); diff != "" {
			fail("đường %s (-chuẩn +được):\n%s", path, diff)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for k := range pl.used {
			seen[k]++
		}
		if len(want.Rows) > 0 {
			seen["rows"]++
		}
		if path == query.PathClickHouse {
			kind := "list"
			if plan.Stats != nil {
				kind = plan.Stats.Cmd.String()
				for _, a := range plan.Stats.Aggs {
					seen["pushed-agg:"+strconv.Itoa(int(a.Fn))]++
				}
			}
			seen["pushed:"+kind]++
		}
	}
	start := time.Now()
	for range 8 {
		wg.Go(func() {
			for i := range next {
				// Vài câu hỏng là đủ để sửa; in cả nghìn bảng khác nhau chỉ che câu đầu.
				if failed.Load() < 5 {
					check(i)
				}
			}
		})
	}
	for i := range queries {
		next <- i
	}
	close(next)
	wg.Wait()

	var pushed []string
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		if strings.HasPrefix(k, "pushed") {
			pushed = append(pushed, k+"="+strconv.Itoa(seen[k]))
		}
	}
	t.Logf("%d câu trong %s: %d biên dịch được, %d có dòng; %s",
		queries, time.Since(start).Round(time.Millisecond), compiled.Load(), seen["rows"], strings.Join(pushed, " "))
	if failed.Load() > 0 || queries < 10_000 {
		return
	}
	// Một bộ sinh suy biến (một lệnh hay một hàm không còn biên dịch được, hay không còn câu nào tới kho) làm bài xanh
	// mà không kiểm gì.
	n := int(queries)                                     //nolint:gosec // G115: số câu nhỏ
	if int(compiled.Load()) < n/2 || seen["rows"] < n/5 { //nolint:gosec // G115: như trên
		t.Errorf("bộ sinh suy biến: xem dòng log ở trên")
	}
	want := []string{}
	for _, c := range []string{"eval", "where", "rex", "sort", "head", "tail", "dedup", "bin", "table", "fields", "rename", "stats", "top", "rare", "timechart", "chart"} {
		want = append(want, "cmd:"+c)
	}
	for _, f := range query.Functions() {
		want = append(want, "fn:"+f.Name)
	}
	for _, c := range []string{"list", "stats", "top", "rare", "timechart", "chart"} {
		want = append(want, "pushed:"+c)
	}
	// values là phép duy nhất kho không nhận.
	for fn := query.AggCount; fn <= query.AggP99; fn++ {
		if fn != query.AggValues {
			want = append(want, "pushed-agg:"+strconv.Itoa(int(fn)))
		}
	}
	slices.SortStableFunc(want, cmp.Compare[string])
	for _, k := range want {
		if seen[k] < 5 {
			t.Errorf("%s chỉ xuất hiện %d lần trong %d câu: bộ sinh không còn kiểm nó", k, seen[k], queries)
		}
	}
}
