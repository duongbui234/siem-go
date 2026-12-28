package storage

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

var _ query.Aggregator = (*Events)(nil)

// aggregateSQL dựng câu gom hai tầng của một AggPlan cùng tham số của nó (LLD 04 mục 3.2). ok = false
// khi điều kiện không dịch đúng hẳn: đếm trên một tập thừa là đếm sai, nên để Go gom.
//
// Tầng trong gom theo (các cột by, event_id), nên bản trùng tính một lần; giờ đầu, giờ cuối lấy trên
// mọi bản, đúng như đường Go. Tầng ngoài đếm và xếp theo p.Largest để LIMIT giữ đúng những nhóm query
// sẽ giữ; thứ tự cuối cùng của bảng do query xếp. Không có by thì tầng ngoài không GROUP BY, nên luôn ra
// một dòng, kể cả khi rỗng.
func aggregateSQL(p query.AggPlan) (sql string, params *chquery.Params, ok bool) {
	var t translator
	cond, level := t.condition(p.Filter)
	if level != exact {
		return "", nil, false
	}
	var inner, keys strings.Builder // "expr AS k0, …" và "k0, …, ", đều kết bằng dấu phẩy
	for i, f := range p.By {
		k := "k" + strconv.Itoa(i)
		inner.WriteString(selectExpr(f) + " AS " + k + ", ")
		keys.WriteString(k + ", ")
	}
	var b strings.Builder
	b.WriteString("SELECT " + keys.String() + "count() AS n, groupUniqArray(s), min(t0), max(t1) FROM (")
	b.WriteString("SELECT " + inner.String() + "event_id, any(source_id) AS s, min(time) AS t0, max(time) AS t1 FROM events")
	b.WriteString(" WHERE " + timeFrom("from") + " AND " + timeBefore("to"))
	t.params.Time("from", p.Range.From)
	t.params.Time("to", p.Range.To)
	if s := t.sources(p.Sources); s != "" {
		b.WriteString(" AND " + s)
	}
	if cond != "" {
		b.WriteString(" AND " + cond)
	}
	b.WriteString(" GROUP BY " + keys.String() + "event_id)")
	list := strings.TrimSuffix(keys.String(), ", ")
	if list != "" {
		// Câu tìm giữ các nhóm có khoá nhỏ nhất, như đường Go gom một lượt (LLD 08 mục 3.7); luật giữ các nhóm lớn nhất
		// (ADR-0036). Thứ tự của cột kho (số, 16 byte địa chỉ, byte của chữ) trùng với compareValues của query.
		order := list
		if p.Largest {
			order = "n DESC, " + list
		}
		b.WriteString(" GROUP BY " + list + " ORDER BY " + order)
	}
	b.WriteString(" LIMIT {max:UInt64}")
	t.params.Uint("max", uint64(p.MaxGroups)+1) //nolint:gosec // G115: query kiểm trần nhóm dương
	return b.String(), &t.params, true
}

// Aggregate cài query.Aggregator: ClickHouse gom ngay tại chỗ, chỉ các nhóm đi qua mạng. Trả tối đa
// MaxGroups+1 nhóm, theo thứ tự p.Largest chọn. Lỗi phân loại như Scan; không bao giờ trả bảng dở. Chặn tới khi máy chủ trả lời,
// hết hạn, hay ctx bị huỷ; gọi đồng thời được.
func (e *Events) Aggregate(ctx context.Context, p query.AggPlan) (query.Table, bool, error) {
	sql, params, ok := aggregateSQL(p)
	if !ok {
		return query.Table{}, false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	rows, err := e.client.Query(ctx, sql, params)
	if err != nil {
		cancel()
		return query.Table{}, false, readError(err)
	}
	defer func() {
		cancel()
		_ = rows.Close()
	}()
	var (
		reader      = newRowReader(p.By)
		count       uint64
		sources     []string
		first, last time.Time
		t           query.Table
	)
	dest := append(slices.Clone(reader.cells), &count, &sources, &first, &last)
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return query.Table{}, false, readError(err)
		}
		row := reader.row()
		by := make([]string, len(p.By))
		for i, f := range p.By {
			by[i] = row.Values[f]
		}
		t.Rows = append(t.Rows, by)
		t.Evidence = append(t.Evidence, query.Evidence{
			Events: count, Sources: slices.Clone(sources), First: first.UTC(), Last: last.UTC(),
		})
	}
	// Câu bị huỷ giữa chừng mà dừng êm thì bảng thiếu nhóm; ctx.Err chặn nốt đường đó.
	if err := cmp.Or(rows.Err(), ctx.Err()); err != nil {
		return query.Table{}, false, readError(err)
	}
	return t, true, nil
}
