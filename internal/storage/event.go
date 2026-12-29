package storage

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
)

// Event đọc một sự kiện theo đúng giờ at và mã id (32 ký tự hex) trong các nguồn sources, cho trang xem sự kiện
// (LLD 08 mục 3.10). found = false khi không có, kể cả khi nó có nhưng thuộc nguồn ngoài sources: người hỏi không được
// biết sự khác nhau.
//
// at không phải để lọc thêm mà để kho khỏi đọc cả 90 ngày: tìm theo event_id một mình là quét. Khoá sắp xếp của bảng
// mở đầu bằng toStartOfHour(time), nhưng ClickHouse (26.8, đã đo) KHÔNG tự suy được điều kiện trên cột đó từ
// "time = at": nó chỉ còn dựa vào cột time đứng thứ tư và đọc cả phần của ngày đó. Vì vậy điều kiện giờ tròn được
// viết rõ; nó luôn đúng khi time = at, nên không bỏ dòng nào. LIMIT 1 làm hai bản cùng mã hiện một lần
// (INV-11); lấy bản vào kho sau cùng, như câu tìm vẫn coi bản mới nhất là sự kiện.
func (e *Events) Event(ctx context.Context, at time.Time, id string, sources query.Sources) (out query.Record, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	fields := append(query.Fields(), query.FieldDNSQuery, query.FieldUnmapped)
	var (
		t      translator
		b      strings.Builder
		when   time.Time
		auth   string
		parser string
		ocsf   string
		geo    string
		origin []string
		// Toạ độ của hai đầu, NULL khi không có: không phải trường của câu nên đọc riêng cho trang sự kiện.
		position [4]*float32
	)
	b.WriteString("SELECT time, received_at, ingest_time, source_auth, parser_version, ocsf_version, " +
		"geo_version, src_lat, src_lon, dst_lat, dst_lon, origin_source_ids")
	for _, f := range fields {
		b.WriteString(", ")
		b.WriteString(selectExpr(f))
	}
	b.WriteString(" FROM events WHERE toStartOfHour(time) = toStartOfHour({at:DateTime64(3, 'UTC')})" +
		" AND time = {at:DateTime64(3, 'UTC')} AND event_id = unhex({id:String})")
	t.params.Time("at", at)
	t.params.String("id", id)
	if s := t.sources(sources); s != "" {
		b.WriteString(" AND ")
		b.WriteString(s)
	}
	b.WriteString(" ORDER BY ingest_time DESC LIMIT 1")

	rows, err := e.client.Query(ctx, b.String(), &t.params)
	if err != nil {
		return query.Record{}, false, readError(err)
	}
	defer func() { _ = rows.Close() }()
	reader := newRowReader(fields)
	dest := append([]any{
		&when, &out.ReceivedAt, &out.IngestedAt, &auth, &parser, &ocsf, &geo,
		&position[0], &position[1], &position[2], &position[3], &origin,
	}, reader.cells...)
	if rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return query.Record{}, false, readError(err)
		}
		found = true
	}
	if err := rows.Err(); err != nil {
		return query.Record{}, false, readError(err)
	}
	if !found {
		return query.Record{}, false, nil
	}
	out.Row = reader.row()
	out.Row.Origin = origin
	out.Row.Time, out.ReceivedAt, out.IngestedAt = when.UTC(), out.ReceivedAt.UTC(), out.IngestedAt.UTC()
	out.Others = []query.Column{
		{Name: "source_auth", Value: auth},
		{Name: "parser_version", Value: parser},
		{Name: "ocsf_version", Value: ocsf},
		{Name: "src_endpoint.location.lat", Value: coordinate(position[0])},
		{Name: "src_endpoint.location.long", Value: coordinate(position[1])},
		{Name: "dst_endpoint.location.lat", Value: coordinate(position[2])},
		{Name: "dst_endpoint.location.long", Value: coordinate(position[3])},
		{Name: "geo_version", Value: geo},
	}
	return out, true, nil
}

// coordinate viết một toạ độ Float32 ngắn nhất mà vẫn đúng từng bit, cho trang sự kiện; NULL thành "".
func coordinate(v *float32) string {
	if v == nil {
		return ""
	}
	return strconv.FormatFloat(float64(*v), 'f', -1, 32)
}
