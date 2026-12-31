package storage

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// clientTimeout là hạn phía client của một câu, gồm cả lúc đọc dòng. Dài hơn trần 30 s của máy chủ,
// để câu chậm (mã 159, người dùng phải thu hẹp câu) khác với đường treo (tạm thời, thử lại).
const clientTimeout = 40 * time.Second

// Events đọc bảng events bằng tài khoản siem_reader. Cài query.Scanner. An toàn khi dùng đồng thời.
type Events struct {
	client  *chquery.Client
	timeout time.Duration
	marks   Marks // nil: câu gom luôn bỏ trùng cả khoảng
	// noEvidence: bằng chứng của mỗi nhóm chỉ còn số sự kiện. Xem ForSearch.
	noEvidence bool
	// oneThread: câu quét chạy bằng một luồng của kho. Xem Background.
	oneThread bool
}

// Trần thời gian của một câu quét nền, ở máy chủ và ở phía gọi. Một luồng quét một ngày lâu hơn câu tương tác nhiều, và
// chạm trần ở đây nghĩa là dò lùi bỏ ngày đó thành khoảng hở; 60 là mức cao nhất tài khoản đọc được xin
// (migrations/clickhouse/accounts.sql). Phía gọi chờ lâu hơn một chút để nhận được lỗi có tên của máy chủ.
const (
	backgroundSeconds = 60
	backgroundTimeout = (backgroundSeconds + 10) * time.Second
)

// Background trả một Events dùng chung client cho việc chạy nền (dò lùi, ADR-0062): mỗi câu quét chỉ dùng một luồng của
// kho, nên một lượt quét nhiều ngày không chiếm hết nhân của máy mà luật theo lịch và câu tìm đang cần. Chậm hơn là cái
// giá đã nhận, nên câu được trần thời gian dài hơn. Chỉ đổi Scan; dùng được từ nhiều goroutine như e.
func (e *Events) Background() *Events {
	out := *e
	out.oneThread, out.timeout = true, backgroundTimeout
	return &out
}

// NewEvents dùng client đã mở; người gọi giữ quyền đóng nó.
func NewEvents(client *chquery.Client) *Events {
	return &Events{client: client, timeout: clientTimeout}
}

var _ query.Scanner = (*Events)(nil)

// timeFrom và timeBefore viết điều kiện "giờ sự kiện từ {param} trở đi" và "trước {param}"; người gọi đặt tham số đó.
//
// Mỗi hàm thêm một điều kiện trên toStartOfHour(time) để kho dùng được khoá sắp xếp: khoá mở đầu bằng biểu thức đó, và
// ClickHouse 26.8 không tự suy nó từ điều kiện trên time, nên thiếu nó thì câu hỏi 15 phút đọc cả ngày (đã đo,
// TestRange_ReadsOnlyItsHours). Điều kiện thêm không bỏ dòng nào: toStartOfHour không giảm khi time tăng, kể cả ngoài
// 1970–2106 nơi nó chặn lại ở hai đầu, nên time >= a kéo theo toStartOfHour(time) >= toStartOfHour(a).
func timeFrom(param string) string {
	p := "{" + param + ":DateTime64(3, 'UTC')}"
	return "time >= " + p + " AND toStartOfHour(time) >= toStartOfHour(" + p + ")"
}

// timeBefore viết điều kiện "trước {param}", kèm điều kiện trên toStartOfHour(time) để kho dùng được khoá sắp xếp. Dùng
// <= cho giờ tròn vì một mốc giữa giờ vẫn còn sự kiện trước nó trong chính giờ đó.
func timeBefore(param string) string {
	p := "{" + param + ":DateTime64(3, 'UTC')}"
	return "time < " + p + " AND toStartOfHour(time) <= toStartOfHour(" + p + ")"
}

// ingestBefore trả phần nối " AND …" chỉ giữ sự kiện kho nhận trước at (query.Plan.IngestedBefore), cùng tham số của nó;
// rỗng khi at zero. Câu danh sách và câu gom cùng dùng, để hai đường đọc đúng một tập sự kiện.
func (t *translator) ingestBefore(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	t.params.Time("ingest_before", at)
	return " AND ingest_time < {ingest_before:DateTime64(3, 'UTC')}"
}

// scanSQL dựng câu quét của một ScanPlan cùng tham số của nó. Cột đầu là time, rồi origin_source_ids khi tập nguồn có
// giới hạn (Run lọc lại cần nó), sau đó đúng các trường của plan.Fields theo thứ tự.
//
// Câu xếp theo plan.Order rồi mới nhất trước (thứ tự query.ScanPlan hứa), và luôn LIMIT theo plan.Max, cả khi lọc gần
// đúng: Run nhận đủ Max dòng mà còn thiếu thì hỏi lại với Max lớn hơn, câu gom thì báo lỗi. Không bỏ trùng ở đây:
// "LIMIT 1 BY event_id" phải nhớ mọi event_id và hết bộ nhớ ở cỡ 86 triệu sự kiện; Go bỏ trùng.
//
// Khi thứ tự là giờ, khoá toStartOfHour(time) đứng trước time. Nó không đổi thứ tự (không giảm khi time tăng) nhưng trùng
// đầu khoá sắp xếp của bảng, nên ClickHouse đọc theo khoá và dừng khi đủ LIMIT thay vì xếp cả khoảng. Xem listSettings.
//
// Câu có lệnh first_seen_* (plan.Seen) nối thêm bảng first_seen (seenJoins) và chọn thêm, sau các trường, hai cột known và
// age cho mỗi lệnh; age là -1 khi chưa biết.
func scanSQL(p query.ScanPlan) (string, *chquery.Params) {
	var t translator
	cond, _ := t.condition(p.Filter)
	where := " WHERE " + timeFrom("from") + " AND " + timeBefore("to")
	t.params.Time("from", p.Range.From)
	t.params.Time("to", p.Range.To)
	if s := t.sources(p.Sources); s != "" {
		where += " AND " + s
	}
	where += t.ingestBefore(p.IngestBefore)
	if cond != "" {
		where += " AND " + cond
	}
	// Sau bộ lọc của câu (không gọi được cột nào của lệnh lookup), trước mọi điều kiện đọc hai cột seen.
	for _, l := range p.Seen {
		t.addSeen(l)
	}
	var b strings.Builder
	b.WriteString("SELECT time")
	if p.Sources.Restricted() {
		b.WriteString(", origin_source_ids")
	}
	for _, f := range p.Fields {
		b.WriteString(", ")
		b.WriteString(selectExpr(f))
	}
	for _, l := range p.Seen {
		b.WriteString(", " + t.slots[l.Known] + ", toInt64(ifNull(" + t.numbers[l.Age] + ", -1))")
	}
	b.WriteString(" FROM events" + t.seenJoins(where) + where)
	// Lệnh lookup và where đầu chuỗi chỉ để đọc ít dòng hơn: điều kiện dịch được thì thu hẹp, không thì bỏ. Go chạy lại.
	t.lookups(p.Lookups)
	for _, w := range p.Where {
		if s, _ := t.condition(w); s != "" {
			b.WriteString(" AND ")
			b.WriteString(s)
		}
	}
	b.WriteString(" ORDER BY ")
	if len(p.Order) == 0 {
		b.WriteString("toStartOfHour(time) DESC, ")
	}
	for _, k := range p.Order {
		if expr, ok := orderBy(k); ok {
			b.WriteString(expr + ", ")
		}
	}
	b.WriteString(newestFirst)
	if p.Max > 0 {
		b.WriteString(" LIMIT {max:UInt64}")
		t.params.Uint("max", uint64(p.Max)) //nolint:gosec // G115: Max dương vừa kiểm
	}
	b.WriteString(listSettings)
	return b.String(), &t.params
}

// newestFirst là phần cuối của mọi ORDER BY trong câu danh sách. ingest_time phân thắng giữa hai bản cùng event_id và
// cùng giờ: người đọc giữ bản đến trước, và bản đó phải là bản kho nhận sau, như trang một sự kiện. Không có nó, hai
// bản khác nội dung (gửi lại đúng lúc nâng parser) được chọn bất kỳ. Giá ở 86,4 triệu sự kiện: câu danh sách thêm
// khoảng 25 ms và 45 MiB (đo ngày 28/12/2026). Câu gom của kho chưa làm vậy (TD-55).
const newestFirst = "time DESC, event_id DESC, ingest_time DESC"

// listSettings là cài đặt của câu danh sách, đo ngày 28/12/2026 trên 86,4 triệu sự kiện ở trần kiểu một máy (800 MB).
// Thiếu ba dòng cuối thì "*" trên cả ngày là lỗi hết bộ nhớ ở trần dòng mặc định (LIMIT 11.101):
//
//   - max_result_rows = 0: Go đếm dòng nó đọc và huỷ câu khi đủ (query.Limits.ScanRows); trần 200.000 của hồ sơ tài khoản
//     sẽ chặn câu trước trần đó.
//   - query_plan_max_limit_for_lazy_materialization = 0: kho đọc cột nặng (raw_data) chỉ cho dòng lọt LIMIT. Mặc định nó
//     thôi làm vậy khi LIMIT quá 10.000.
//   - max_block_size = 8192: đọc ngược theo khoá thì dừng được sau vài khối; khối mặc định 65.000 dòng làm kho đọc cả bảng.
//   - max_bytes_before_remerge_sort: khi xếp theo cột khác giờ, cắt về LIMIT dòng mỗi 100 MB; mặc định 1 GB lớn hơn trần.
const listSettings = " SETTINGS max_result_rows = 0, query_plan_max_limit_for_lazy_materialization = 0," +
	" max_block_size = 8192, max_bytes_before_remerge_sort = 100000000"

var _ query.Sorter = (*Events)(nil)

// CanSort cài query.Sorter: true khi mọi khoá có biểu thức ORDER BY cho đúng thứ tự của query.
func (e *Events) CanSort(keys []query.SortKey) bool {
	return !slices.ContainsFunc(keys, func(k query.SortKey) bool {
		_, ok := orderBy(k)
		return !ok
	})
}

// orderBy dịch một khoá của sort thành các mục ORDER BY xếp đúng như query: thiếu cuối ở cả hai chiều, rồi số trước chữ,
// số theo giá trị, chữ theo bản hạ A–Z rồi theo byte, địa chỉ theo 16 byte; chiều giảm chỉ đảo trong từng loại. Đây là
// danh sách duy nhất các khoá kho được xếp, mỗi loại có ca so hai đường. type_uid không có trong đó: số quá 15 chữ số
// được query coi là chữ.
func orderBy(k query.SortKey) (string, bool) {
	dir := " ASC"
	if k.Desc {
		dir = " DESC"
	}
	f := k.Field
	switch {
	case f == query.FieldTime:
		// Giờ tròn đứng trước để kho đọc theo khoá sắp xếp (xem scanSQL).
		return "toStartOfHour(time)" + dir + ", time" + dir, true
	case f >= query.NumFields || f == query.FieldCount || f == query.FieldTypeUID || columns[f] == "":
		return "", false
	}
	col := columns[f]
	switch f.Kind() {
	case query.KindNumber:
		if f.ZeroIsMissing() {
			return col + " = 0, " + col + dir, true
		}
		return col + dir, true
	case query.KindIP:
		return col + " = toIPv6('::'), " + col + dir, true
	case query.KindEventID:
		return col + dir, true
	case query.KindString:
		// Cùng định nghĩa "số" với query: dấu trừ tuỳ chọn, chữ số, phần lẻ tuỳ chọn, tổng không quá 15 chữ số.
		// toDecimal128 giữ đúng từng giá trị; số bằng nhau ("007", "7") thì không so tiếp bằng chữ.
		number := "(match(" + col + ", '^-?[0-9]+([.][0-9]+)?$') AND length(replaceRegexpAll(" + col + ", '[^0-9]', '')) <= 15)"
		return col + " = '', NOT " + number +
			", toDecimal128OrZero(if(" + number + ", " + col + ", ''), 15)" + dir +
			", if(" + number + ", '', lower(" + col + "))" + dir +
			", if(" + number + ", '', " + col + ")" + dir, true
	}
	return "", false
}

// selectExpr là biểu thức đọc một trường: mọi số về UInt64, event_id về hex chữ thường; chữ và địa
// chỉ đọc nguyên.
func selectExpr(f query.Field) string {
	switch f.Kind() {
	case query.KindNumber:
		return "toUInt64(" + columns[f] + ")"
	case query.KindEventID:
		return "lower(hex(" + columns[f] + "))"
	case query.KindString, query.KindIP:
	}
	return columns[f]
}

// rowReader giữ chỗ cho Scan chép các trường của một dòng vào, dùng lại cho mọi dòng của một câu.
// Câu nào đọc thêm cột khác (giờ, số đếm) thì tự đặt con trỏ của nó trước hay sau cells.
type rowReader struct {
	fields []query.Field
	text   []string
	number []uint64
	addr   []netip.Addr
	cells  []any // con trỏ vào các ô trên, đúng thứ tự của fields
}

// newRowReader chuẩn bị chỗ cho các cột của fields.
func newRowReader(fields []query.Field) *rowReader {
	r := &rowReader{
		fields: fields,
		text:   make([]string, len(fields)),
		number: make([]uint64, len(fields)),
		addr:   make([]netip.Addr, len(fields)),
	}
	for i, f := range fields {
		switch f.Kind() {
		case query.KindNumber:
			r.cells = append(r.cells, &r.number[i])
		case query.KindIP:
			r.cells = append(r.cells, &r.addr[i])
		case query.KindString, query.KindEventID:
			r.cells = append(r.cells, &r.text[i])
		}
	}
	return r
}

// row đổi các ô vừa Scan thành query.Row theo hợp đồng của nó: trường thiếu là "" (cổng và
// original_size bằng 0, địa chỉ "::"), địa chỉ IPv4 bọc IPv6 được gỡ. Time để người gọi điền.
func (r *rowReader) row() query.Row {
	var out query.Row
	for i, f := range r.fields {
		switch f.Kind() {
		case query.KindNumber:
			if n := r.number[i]; n != 0 || !f.ZeroIsMissing() {
				out.Values[f] = strconv.FormatUint(n, 10)
			}
		case query.KindIP:
			if a := r.addr[i]; a != netip.IPv6Unspecified() {
				out.Values[f] = a.Unmap().String()
			}
		case query.KindString, query.KindEventID:
			out.Values[f] = r.text[i]
		}
	}
	return out
}

// Scan cài query.Scanner: đưa dòng theo luồng, không giữ cả kết quả trong bộ nhớ. Vòng lặp dừng sớm
// thì câu bị huỷ ở máy chủ. Đọc không xong vì bất cứ lý do gì thì phần tử cuối là lỗi: trần của máy
// chủ là *query.LimitError, còn lại là *chquery.Error đã phân nhóm.
func (e *Events) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	return func(yield func(query.Row, error) bool) {
		ctx, cancel := context.WithTimeout(ctx, e.timeout)
		sql, params := e.scanStatement(p)
		rows, err := e.client.Query(ctx, sql, params)
		if len(p.Lookups) > 0 && chquery.MissingDictionary(err) {
			// Kho chưa có bản của bảng (vừa nâng cấp, khôi phục): đọc rộng hơn, Go tra bằng bản đã gắn.
			p.Lookups, p.Where = nil, nil
			sql, params = e.scanStatement(p)
			rows, err = e.client.Query(ctx, sql, params)
		}
		if err != nil {
			cancel()
			yield(query.Row{}, readError(err))
			return
		}
		// Huỷ trước rồi mới Close: Close một câu chưa huỷ sẽ đọc cho hết phần còn lại.
		defer func() {
			cancel()
			_ = rows.Close()
		}()
		var (
			at     time.Time
			origin []string
		)
		reader := newRowReader(p.Fields)
		dest := []any{&at}
		if p.Sources.Restricted() {
			dest = append(dest, &origin)
		}
		dest = append(dest, reader.cells...)
		known, age := make([]string, len(p.Seen)), make([]int64, len(p.Seen))
		for i := range p.Seen {
			dest = append(dest, &known[i], &age[i])
		}
		for rows.Next() {
			if err := rows.Scan(dest...); err != nil {
				yield(query.Row{}, readError(err))
				return
			}
			row := reader.row()
			row.Time, row.Origin = at.UTC(), origin
			if len(p.Seen) > 0 {
				row.Seen = make([]query.SeenValue, len(p.Seen))
				for i := range row.Seen {
					row.Seen[i] = query.SeenValue{Known: known[i]}
					if age[i] >= 0 {
						row.Seen[i].Age, row.Seen[i].HasAge = age[i], true
					}
				}
			}
			if !yield(row, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(query.Row{}, readError(err))
		}
	}
}

// scanStatement là scanSQL cộng phần riêng của e. scanSQL kết thúc bằng mệnh đề SETTINGS, nên cài đặt thêm vào chỉ việc
// nối sau dấu phẩy.
func (e *Events) scanStatement(p query.ScanPlan) (string, *chquery.Params) {
	sql, params := scanSQL(p)
	if e.oneThread {
		sql += ", max_threads = 1, max_execution_time = " + strconv.Itoa(backgroundSeconds)
	}
	return sql, params
}

// readError đổi lỗi chạm trần của máy chủ thành *query.LimitError, để người gọi chỉ phải biết một
// kiểu cho mọi trần; lỗi khác giữ nguyên, đã phân nhóm ở chquery.
func readError(err error) error {
	che, ok := errors.AsType[*chquery.Error](err)
	if !ok {
		return err
	}
	if che.Busy() {
		return fmt.Errorf("%w: %w", query.ErrBusy, err)
	}
	switch che.Limit() {
	case chquery.LimitRows:
		return &query.LimitError{Limit: query.LimitRows, Err: err}
	case chquery.LimitTime:
		return &query.LimitError{Limit: query.LimitTime, Err: err}
	case chquery.LimitMemory:
		return &query.LimitError{Limit: query.LimitMemory, Err: err}
	case chquery.LimitNone:
	}
	return err
}
