package storage

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/netip"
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

// timeBefore: xem timeFrom. Dùng <= cho giờ tròn vì một mốc giữa giờ vẫn còn sự kiện trước nó trong chính giờ đó.
func timeBefore(param string) string {
	p := "{" + param + ":DateTime64(3, 'UTC')}"
	return "time < " + p + " AND toStartOfHour(time) <= toStartOfHour(" + p + ")"
}

// scanSQL dựng câu quét của một ScanPlan cùng tham số của nó. Cột đầu là time, sau đó đúng các
// trường của plan.Fields theo thứ tự.
//
// Khi điều kiện đúng hẳn, câu có LIMIT theo plan.Max; câu danh sách (NewestFirst) khi đó thêm LIMIT 1
// BY event_id đứng trước, giữ bản mới nhất, để Max đếm sự kiện khác nhau. Lọc gần đúng thì không LIMIT
// cái nào: cắt trước khi Go lọc là trả thiếu, và bỏ trùng trước khi Go lọc có thể giữ đúng bản không
// khớp (Go tự bỏ trùng). Câu gom đọc mọi bản, vì giờ đầu, giờ cuối tính trên cả bản trùng (như min,
// max của Aggregate).
//
// max_result_rows = 0 vì Go đếm dòng nó đọc và huỷ câu khi đủ (query.Limits.ScanRows); trần 200.000
// của hồ sơ tài khoản sẽ chặn câu trước trần đó.
func scanSQL(p query.ScanPlan) (string, *chquery.Params) {
	var t translator
	cond, exact := t.condition(p.Filter)
	var b strings.Builder
	b.WriteString("SELECT time")
	for _, f := range p.Fields {
		b.WriteString(", ")
		b.WriteString(selectExpr(f))
	}
	b.WriteString(" FROM events WHERE " + timeFrom("from") + " AND " + timeBefore("to"))
	t.params.Time("from", p.Range.From)
	t.params.Time("to", p.Range.To)
	// Điều kiện nguồn đúng hẳn, nên không đổi việc có được LIMIT hay không.
	if s := t.sources(p.Sources); s != "" {
		b.WriteString(" AND ")
		b.WriteString(s)
	}
	if cond != "" {
		b.WriteString(" AND ")
		b.WriteString(cond)
	}
	if p.NewestFirst {
		b.WriteString(" ORDER BY time DESC, event_id DESC")
	}
	if exact && p.Max > 0 {
		if p.NewestFirst {
			b.WriteString(" LIMIT 1 BY event_id")
		}
		b.WriteString(" LIMIT {max:UInt64}")
		t.params.Uint("max", uint64(p.Max)) //nolint:gosec // G115: Max dương vừa kiểm
	}
	b.WriteString(" SETTINGS max_result_rows = 0")
	return b.String(), &t.params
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
		sql, params := scanSQL(p)
		rows, err := e.client.Query(ctx, sql, params)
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
		var at time.Time
		reader := newRowReader(p.Fields)
		dest := append([]any{&at}, reader.cells...)
		for rows.Next() {
			if err := rows.Scan(dest...); err != nil {
				yield(query.Row{}, readError(err))
				return
			}
			row := reader.row()
			row.Time = at.UTC()
			if !yield(row, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(query.Row{}, readError(err))
		}
	}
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
