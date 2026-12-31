package query

import (
	"cmp"
	"context"
	"encoding/json"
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
	// LargestGroups giữ các nhóm nhiều sự kiện nhất khi quá trần, thay vì các nhóm có khoá nhỏ nhất. Luật dùng nó: kẻ
	// tấn công đẻ nhiều tên giả thì nhóm của chúng nhỏ, không đẩy được nhóm đáng ngờ ra (ADR-0036). Khi đó Go giữ mọi
	// nhóm trong lúc đọc, bộ nhớ bị chặn bởi ScanRows.
	LargestGroups bool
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
	// Origin là các nguồn đã làm nên một tín hiệu; rỗng ở mọi sự kiện khác. Không phải một trường hỏi được: nó chỉ để
	// xét quyền, và kho chỉ cần điền khi ScanPlan.Sources có giới hạn.
	Origin []string
	// Seen là câu trả lời của kho cho ScanPlan.Seen, cùng thứ tự; nil khi câu không đọc bảng first_seen_*.
	Seen []SeenValue
	// extra[i] là các giá trị của trường động FieldExtra+i: Run điền "unmapped.*" từ Values[FieldUnmapped], eval điền
	// cột của nó.
	extra [][]string
	env   *env // giờ, múi giờ và cờ của lần chạy, cho các hàm
	// lower là raw_data đã hạ A–Z, tính một lần cho mọi phép tìm từ của câu.
	lower   string
	lowered bool
	// obj là Values[FieldUnmapped] đã giải, một lần cho mọi câu mà MatchRow thử trên dòng này.
	obj     map[string]json.RawMessage
	objRead bool
	// fold nhớ bản hạ A–Z của các cột, cho MatchRow; nil ở đường khác, nơi mỗi dòng chỉ một câu hỏi tới.
	fold *foldCache
	// seq là chỗ của dòng theo thứ tự mặc định (thứ tự đến), để sort phân thắng; ev là bằng chứng của dòng sau stats;
	// keys là khoá sắp xếp mà sort đang dùng.
	seq  int
	ev   *Evidence
	keys []sortKey
	// pivot là ô các cột đường của timechart, chart; chúng chỉ để in, lệnh sau không gọi tên được.
	pivot []string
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
	// Lookups và Where là các lệnh lookup và where đứng đầu chuỗi lệnh. Kho được dùng chúng để đọc ít dòng hơn, cũng như
	// Filter: rộng hơn thì được, hẹp hơn thì không. Run chạy lại mọi lệnh trên từng dòng.
	Lookups []StoreLookup
	Where   []Expr
	// Seen là các lệnh first_seen_* của câu. Khác Lookups, kho PHẢI làm chúng: mỗi dòng đưa lên mang Row.Seen cùng thứ tự,
	// vì Run không có bảng first_seen để tự tra.
	Seen []SeenLookup
	// IngestBefore khác zero: chỉ đưa sự kiện kho nhận trước giờ này (Plan.IngestedBefore). Kho PHẢI lọc đúng: dòng không
	// mang giờ vào kho nên Run không lọc lại được.
	IngestBefore time.Time
	// Order: xếp theo các khoá này trước, đúng như "sort" của Run, rồi mới theo thứ tự mặc định. Chỉ đặt khi kho cài
	// Sorter và nhận các khoá.
	//
	// Thứ tự mặc định, kho luôn phải giữ: dòng mới hơn đến trước, cùng giờ thì event_id lớn trước. Kho được đưa cả bản
	// trùng của một sự kiện; Run tính mỗi sự kiện một lần, theo bản gặp đầu tiên.
	Order []SortKey
	// Max: kho đưa nhiều nhất Max dòng, cả khi lọc gần đúng: đưa đúng Max dòng nghĩa là có thể còn, và người gọi hỏi
	// lại với Max lớn hơn (câu danh sách) hay báo lỗi (câu gom). 0 là không trần.
	Max int
}

// AggPlan là phép gom Run giao cho kho.
type AggPlan struct {
	Filter  Expr
	Range   TimeRange
	Sources Sources // tập nguồn được đọc; kho phải lọc đúng hẳn theo nó
	// IngestBefore như ở ScanPlan: khác zero thì chỉ gom sự kiện kho nhận trước giờ này, lọc đúng hẳn.
	IngestBefore time.Time
	// Stats là lệnh gom. Bins là các lệnh bin đứng trước nó, theo thứ tự. Lookups và Where là các lệnh lookup và where
	// trước stats; kho phải lọc đúng hẳn theo Where, sau khi mỗi sự kiện còn một dòng. Ngoài chúng, trước stats không còn
	// lệnh nào đổi dòng.
	Stats   *Stats
	Bins    []*Bin
	Lookups []StoreLookup
	Where   []Expr
	// Span là độ rộng ô của timechart, 0 với lệnh khác. Zone là múi giờ cắt ô từ một ngày, không bao giờ nil; kho đọc
	// nó qua Edges.
	Span      time.Duration
	Zone      *time.Location
	MaxGroups int // kho trả tối đa MaxGroups+1 nhóm; thêm một để Run biết là còn nữa
	// Largest: xếp nhóm nhiều sự kiện trước khi cắt; false là xếp theo ô thời gian rồi giá trị khoá, nhỏ trước.
	Largest bool
	// MaxBytes là số byte khoá và giá trị tối đa của các nhóm trả về; quá thì kho trả *LimitError.
	MaxBytes int
}

// Edges trả đầu các ô rộng span (từ một ngày) phủ Range, cắt đúng như đường Go. Kho xếp sự kiện vào các mốc này thay vì
// tự cắt ngày: ClickHouse mang dữ liệu múi giờ riêng, có thể không phải bản mà Go đọc, và hai bản đổi giờ khác nhau là
// hai bảng khác nhau. ok = false khi quá trần số ô.
func (p AggPlan) Edges(span time.Duration) (edges []time.Time, ok bool) {
	edges, _, err := timeBuckets(span, p.Range, p.Zone)
	return edges, err == nil
}

// StoreGroup là một nhóm kho đã gom xong. Mỗi sự kiện được tính đúng một lần, theo giá trị của bản mới nhất khớp bộ lọc.
type StoreGroup struct {
	Bucket time.Time // đầu ô của timechart
	By     []string  // giá trị các trường Stats.Keys(), dạng của Row.Values
	// Series là giá trị đường của timechart, chart. Other: nhóm này gộp mọi đường ngoài Stats.Limit đường nhiều sự kiện
	// nhất, và Series bỏ trống.
	Series   string
	Other    bool
	Evidence Evidence // First, Last tính trên mọi bản của các sự kiện
	// Values là kết quả từng phép theo thứ tự Stats.Aggs, đã viết thành chữ như đường Go viết; nil là thiếu. Ô của phép
	// count để nil: số đó là Evidence.Events.
	Values [][]string
	Total  uint64 // top, rare: số sự kiện có trường chính trong nhóm "by"
}

// Scanner đọc sự kiện. Được trả THỪA dòng (Run lọc lại), không được trả THIẾU: đọc không xong vì bất
// cứ lý do gì thì phải đưa ra lỗi, không được dừng êm. Vòng lặp dừng sớm thì iterator phải tự trả
// tài nguyên trước khi trả về.
type Scanner interface {
	Scan(ctx context.Context, p ScanPlan) iter.Seq2[Row, error]
}

// Sorter là Scanner xếp được theo một số khoá đúng như Run xếp. Kho không cài, hay không nhận khoá, thì Run đọc cả
// khoảng rồi tự xếp.
type Sorter interface {
	CanSort(keys []SortKey) bool
}

// Aggregator gom ngay trong kho. ok = false khi kho không tính được đúng như Go (điều kiện không dịch đúng hẳn, phép hay
// trường chưa đẩy được); khi đó Run tự gom. Kho trả đúng hoặc không trả: một con số lệch Go là lỗi (INV-08).
type Aggregator interface {
	Aggregate(ctx context.Context, p AggPlan) (groups []StoreGroup, ok bool, err error)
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
	FlagGroups       = "groups"        // nhiều nhóm hơn trần, chỉ giữ một phần; số của mỗi nhóm giữ lại vẫn đúng
	FlagValues       = "values"        // values bỏ bớt giá trị sau giá trị thứ 100
	FlagStringLength = "string-length" // một hàm đã cắt bớt chữ nó sinh ra ở 8 KiB
	FlagSort         = "sort"          // sort không nêu N đã bỏ những dòng sau dòng thứ 10.000

	// Ba cờ của câu thử luật trên log cũ (LLD 09 mục 3.7). Hai cờ đầu nghĩa là những ngày cũ nhất chưa được thử.
	FlagBacktestTime  = "backtest-time"  // hết thời gian dành cho một lần thử
	FlagBacktestCap   = "backtest-cap"   // đã giữ đủ số lần khớp, hay một câu chạm trần của kho
	FlagBacktestLimit = "backtest-limit" // một cửa sổ quá trần, nên số của ngày đó là số tối thiểu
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
	// LimitGroups: quá trần nhóm (hay values) ở chỗ kết quả bị cắt đi tiếp vào phép xếp hạng, gom hay pivot.
	LimitGroups = "groups"
	// LimitBuckets: timechart quá 10.000 ô thời gian.
	LimitBuckets = "buckets"
)

// LimitError là câu chạm một trần mà không trả được kết quả đúng: phải thu khoảng thời gian hay thêm
// điều kiện. Kho cũng báo bằng kiểu này, nên người gọi chỉ phải biết một kiểu.
type LimitError struct {
	Limit string // một hằng Limit…: rows, time, memory, groups, buckets
	Err   error  // lỗi của kho, nil khi trần là của Go
}

// limitAdvice là việc nên làm khi chạm một trần, nếu khác "thu khoảng giờ".
var limitAdvice = map[string]string{
	LimitGroups:  "a result cut at the group or value limit cannot be ranked or pivoted: add filters, group by fewer fields, or use top",
	LimitBuckets: "use a larger span or a shorter time range",
}

// Error nói trần nào và làm gì tiếp.
func (e *LimitError) Error() string {
	s := "query exceeded the " + e.Limit + " limit: " + cmp.Or(limitAdvice[e.Limit], "narrow the time range or add filters")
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
// Trả *LimitError khi lệnh gom đọc quá ScanRows dòng, quá trần bộ nhớ, hay phải xếp hạng trên một phần các nhóm: một
// con số tính trên nửa dữ liệu là con số sai.
// Lỗi của kho được trả nguyên, không bao giờ kèm bảng dở. Chặn cho tới khi xong hay ctx bị huỷ; gọi
// đồng thời được nếu s cho phép.
func Run(ctx context.Context, s Store, p *Plan, r TimeRange, src Sources, l Limits) (Table, error) {
	if !r.From.Before(r.To) {
		return Table{}, errors.New("query: the time range is empty")
	}
	if l.ScanRows < 1 || l.Groups < 1 || l.ListRows < 1 || l.ListBytes < 1 {
		return Table{}, errors.New("query: limits are not set; start from DefaultLimits")
	}
	if p.unbound {
		return Table{}, errUnbound
	}
	if p.ReadsSeen() && !src.CoversEverySource() {
		return Table{}, ErrNeedAllSources
	}
	r = r.millis()
	if p.Input != nil {
		// Bảng tra không nằm trong kho: đọc nó thay cho kho, không gom ở kho, và không lọc theo nguồn vì dòng của bảng
		// không thuộc nguồn nào.
		s, src = Store{Scanner: tableScanner{in: p.Input, at: r.From}}, AllSources()
	}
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
	// read là số dòng kho đã đưa; drained: người nhận lấy hết dãy mà không tự dừng.
	read    int
	drained bool
}

// rows là iter.Seq của các dòng khớp bộ lọc, đánh số theo thứ tự đến. Người nhận dừng thì việc đọc kho dừng theo.
func (f *feed) rows(yield func(*Row) bool) {
	var seen map[string]struct{}
	if f.unique {
		seen = make(map[string]struct{})
	}
	seq, stopped := 0, false
	f.read, f.cut, f.err = scan(f.ctx, f.s, f.plan, f.e, f.max, func(row *Row) bool {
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
		ok := yield(row)
		stopped = !ok
		return ok
	})
	f.drained = !stopped && !f.cut && f.err == nil
}

// stats chạy câu có lệnh gom: ở kho khi được, không thì ở Go.
func stats(ctx context.Context, s Store, p *Plan, e *env, r TimeRange, src Sources, l Limits) (Table, error) {
	gather := p.Stats
	var buckets []time.Time
	var span time.Duration
	if gather.Cmd == GatherTimechart {
		var err error
		if buckets, span, err = timeBuckets(gather.Span, r, e.zone); err != nil {
			return Table{}, err
		}
	}
	if push, whole := pushdown(p.Pre); whole && s.Aggregator != nil {
		zone := e.zone
		if zone == nil {
			zone = time.UTC
		}
		groups, ok, err := s.Aggregator.Aggregate(ctx, AggPlan{
			Filter: p.Filter, Range: r, Sources: src, Stats: gather, Bins: push.bins, Lookups: push.lookups,
			Where: push.where, Span: span, Zone: zone,
			MaxGroups: l.Groups, Largest: l.LargestGroups, MaxBytes: gatherFactor * l.ListBytes, IngestBefore: p.ingestBefore,
		})
		if err != nil {
			return Table{}, err
		}
		if ok {
			g, err := fromStore(gather, groups, src)
			if err != nil {
				return Table{}, err
			}
			g.buckets = buckets
			return finish(p, e, g, l, PathClickHouse)
		}
	}
	g, err := aggregate(ctx, s.Scanner, p, e, r, src, l, buckets, span)
	if err != nil {
		return Table{}, err
	}
	return finish(p, e, g, l, PathGo)
}

// fromStore đổi các nhóm kho trả thành nhóm của bộ gom, kiểm rằng chúng đúng hình: sai số khoá hay số phép, hoặc có
// nguồn ngoài phạm vi, là kho sai và bảng đó không được trả.
func fromStore(s *Stats, in []StoreGroup, src Sources) (*gathered, error) {
	out := &gathered{groups: make([]*group, len(in))}
	if s.Cmd == GatherTop || s.Cmd == GatherRare {
		out.totals = make(map[string]uint64)
	}
	_, hasSeries := s.SeriesField()
	for i, x := range in {
		if len(x.By) != len(s.Keys()) || len(x.Values) != len(s.Aggs) {
			return nil, errors.New("query: the aggregator returned a malformed group")
		}
		// Kho đã lọc theo src; nguồn lạ trong bằng chứng nghĩa là nó lọc sai.
		// Bằng chứng không kèm nguồn gốc, nên nhóm có tín hiệu bị từ chối khi tập có giới hạn. Đường có bằng chứng là
		// đường của luật, và luật không đọc tín hiệu.
		if slices.ContainsFunc(x.Evidence.Sources, func(id string) bool { return !src.Allows(id, nil) }) {
			return nil, errors.New("query: the aggregator returned a source outside the allowed set")
		}
		g := &group{by: x.By, evidence: x.Evidence, other: x.Other, cells: make([]cell, len(s.Aggs))}
		if s.Cmd == GatherTimechart {
			g.bucket = x.Bucket.UnixNano()
		}
		if hasSeries && !x.Other {
			g.series = []string{x.Series}
		}
		for j, a := range s.Aggs {
			if a.Fn != AggCount {
				g.cells[j] = cell{done: true, ready: x.Values[j]}
			}
		}
		if out.totals != nil {
			var by string
			if len(s.By) == 2 {
				by = x.By[0]
			}
			out.totals[by] = x.Total
		}
		out.groups[i] = g
	}
	return out, nil
}

// errCutBeforeStats là lý do của LimitError khi lệnh trước stats đã bỏ bớt dòng: đếm trên phần còn lại là đếm sai.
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

// FormatTime viết t đúng như cột giờ của một bảng kết quả.
func FormatTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// ctxCheckEvery là số dòng giữa hai lần hỏi ctx trong vòng lọc.
const ctxCheckEvery = 64 // một dòng 64 KiB qua một regex lớn có thể mất hàng chục ms

// scan đọc kho theo plan, lọc lại khoảng thời gian và điều kiện bằng Go, đưa dòng khớp cho keep.
// keep trả false thì dừng. read là số dòng đã đọc; cut = true khi kho còn dòng sau khi đã đọc maxRows.
func scan(ctx context.Context, s Scanner, plan ScanPlan, e *env, maxRows int, keep func(*Row) bool) (read int, cut bool, err error) {
	for row, err := range s.Scan(ctx, plan) {
		if err != nil {
			return read, false, err
		}
		if read == maxRows {
			return read, true, nil
		}
		if read++; read%ctxCheckEvery == 0 && ctx.Err() != nil {
			return read, false, ctx.Err()
		}
		row.env = e
		// Dòng của inputlookup đã mang sẵn cột của bảng; dòng của kho thì chưa có ô nào.
		if len(plan.Extra) > 0 && row.extra == nil {
			row.extra = unmappedValues(row.Values[FieldUnmapped], plan.Extra)
		}
		// Cột của lệnh first_seen_* do kho điền; lệnh trong chuỗi không làm gì với chúng.
		for i, v := range row.Seen {
			if i == len(plan.Seen) {
				break
			}
			row.set(plan.Seen[i].Known, v.Known)
			if v.HasAge {
				row.set(plan.Seen[i].Age, strconv.FormatInt(v.Age, 10))
			}
		}
		// Điều kiện nguồn xét riêng: mọi plan đều đọc trường source_id (listFields và aggregate).
		if !plan.Range.Contains(row.Time) || !plan.Sources.Allows(row.Values[FieldSourceID], row.Origin) || !match(plan.Filter, &row) {
			continue
		}
		if !keep(&row) {
			return read, false, nil
		}
	}
	// Kho phải đưa ra lỗi khi bị huỷ; hỏi thêm một lần để một kho dừng êm không thành kết quả "đủ".
	return read, false, ctx.Err()
}

// listRead là cách đọc kho cho một câu danh sách.
type listRead struct {
	// need > 0: đọc từng đợt, bắt đầu từ chừng need dòng và hỏi thêm khi thiếu; 0: đọc cả khoảng một lần.
	need int
	// order là khoá sort đẩy xuống kho; nil là thứ tự mặc định.
	order []SortKey
	// perEvent: sort là lệnh đầu tiên phụ thuộc thứ tự, nên chính nó bỏ bản trùng, giữ bản đứng đầu bảng. Nhờ vậy kho xếp
	// hay Go xếp đều ra cùng bảng mà không phải tìm bản mới nhất trước.
	perEvent bool
}

// planRead chọn cách đọc. Lệnh chỉ cần phần đầu (không lệnh nào, head, sort mà kho xếp được) thì đọc từng đợt; tail, hay
// sort kho không xếp được, phải thấy cả khoảng. dedup đứng trước sort thì không đẩy sort: "dòng đầu" của dedup là theo
// thứ tự mặc định. Còn một sort nữa phía sau cũng không đẩy: sort đó phân thắng bằng thứ tự dòng đến, mà kho xếp hộ thì
// thứ tự đến không còn là thứ tự mặc định.
func planRead(p *Plan, s Scanner, listRows int) listRead {
	deduped := false
	for i, stage := range p.Pre {
		switch stage := stage.(type) {
		case *Head:
			return listRead{need: min(stage.N, listRows+1)}
		case *Tail:
			return listRead{}
		case *Dedup:
			deduped = true
		case *Sort:
			sorter, ok := s.(Sorter)
			again := slices.ContainsFunc(p.Pre[i+1:], func(x Stage) bool { _, sorts := x.(*Sort); return sorts })
			if deduped || again || !ok || !sorter.CanSort(stage.Keys) {
				return listRead{perEvent: !deduped}
			}
			return listRead{need: min(stage.N, headAfter(p.Pre[i+1:], stage.N)), order: stage.Keys, perEvent: true}
		case *Eval, *Where, *Rex, *Bin, *Project, *Rename, *Lookup:
		}
	}
	return listRead{need: listRows + 1}
}

// headAfter trả N của head đứng ngay sau, bỏ qua các lệnh chỉ đổi cột; không có thì def.
func headAfter(stages []Stage, def int) int {
	for _, s := range stages {
		switch s := s.(type) {
		case *Project, *Rename:
		case *Head:
			return s.N
		default:
			return def
		}
	}
	return def
}

// list chạy câu không có stats: sự kiện khớp, mới nhất trước, mỗi event_id một dòng, qua chuỗi lệnh.
func list(ctx context.Context, s Scanner, p *Plan, e *env, r TimeRange, src Sources, l Limits) (Table, error) {
	base := []Field{FieldEventID, FieldSourceID} // bỏ trùng và lọc nguồn đọc chúng dù bảng không in
	for _, c := range p.cols {
		if c.f < FieldExtra {
			base = append(base, c.f)
		}
	}
	how := planRead(p, s, l.ListRows)
	push, _ := pushdown(p.Pre)
	plan := ScanPlan{
		Filter: p.Filter, Range: r, Sources: src, Fields: fieldsOf(p, base), Extra: p.Extra, Order: how.order,
		Lookups: tableLookups(push.lookups), Where: push.where, Seen: p.seenLookups(), IngestBefore: p.ingestBefore,
	}
	all := l.ScanRows + 1 // thêm một để biết còn nữa
	k := all
	if how.need > 0 {
		k = how.need + how.need/10 + 100
	}
	// Mỗi đợt đọc lại từ đầu với k gấp mười, nên tổng số dòng đọc thừa không quá một phần chín của đợt cuối.
	for ; ; k *= 10 {
		plan.Max = min(k, all)
		t, short, err := readList(ctx, s, p, e, plan, how, l)
		if err != nil || !short || plan.Max == all {
			return t, err
		}
	}
}

// readList đọc một đợt và dựng bảng. short báo đợt này có thể thiếu: kho đưa đúng plan.Max dòng, Go lấy hết mà vẫn chưa
// đủ, nên phải hỏi lại với Max lớn hơn.
func readList(ctx context.Context, s Scanner, p *Plan, e *env, plan ScanPlan, how listRead, l Limits) (t Table, short bool, err error) {
	t = Table{Path: PathGo}
	if how.order != nil {
		t.Path = PathClickHouse // việc xếp chạy ở kho
	}
	for _, c := range p.cols {
		t.Columns = append(t.Columns, c.name)
	}
	source := &feed{ctx: ctx, s: s, plan: plan, e: e, max: l.ScanRows, unique: !how.perEvent}
	held := &buffer{budget: bufferFactor * l.ListBytes, perEvent: how.perEvent}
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
		return Table{}, false, source.err
	}
	if source.cut {
		t.cut(FlagScannedRows)
	}
	t.flagBuffer(held)
	short = source.drained && source.read == plan.Max
	// Kho đã xếp: đủ need sự kiện khác nhau trong heap thì dòng chưa đọc không chen vào được nữa. Heap bị co vì trần byte
	// thì đọc thêm cũng không giữ được hơn.
	if short && how.order != nil && held.sort != nil {
		short = held.sort.held < how.need && !held.sort.shrunk
	}
	return t, short, nil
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
