package storage

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Số đếm cho việc báo nguồn đổi định dạng (LLD 11e mục 3). Hai câu cho một khoảng ingest_time: một câu đếm mỗi nguồn
// một dòng, một câu gom dòng theo tập khoá unmapped. Cả hai chỉ chạm các khối vào kho trong khoảng đó nhờ
// idx_ingest_time, nên giá không tăng theo hạn giữ log.

const (
	// shapesPerSource là trần số "hình" khoá trả về cho mỗi nguồn trong một khoảng. Hình hiếm hơn bị bỏ, tức dòng của nó
	// không được tính là lạ: khoá sinh theo từng dòng không làm câu trả lời phình theo số dòng.
	shapesPerSource = 50

	// formatCountsSelect, mảng đếm trường cốt lõi (coreCounts) rồi formatCountsFrom ghép thành một câu. "Giờ ghi trong log" là metadata.original_time khi giờ đó đã bị thay
	// bằng giờ nhận (time_suspect), còn lại là time; lấy time thôi thì đúng những dòng lệch xa nhất lại trông như không lệch.
	// quantileExactIf trả 0 khi không dòng nào lệch.
	formatCountsSelect = `WITH
    if(time_suspect = 1, coalesce(parseDateTime64BestEffortOrNull(JSONExtractString(ocsf_json, 'metadata', 'original_time'), 3, 'UTC'), time), time) AS logged,
    dateDiff('second', received_at, logged) AS off_s,
    abs(off_s) >= {skew:UInt64} AS late,
    (class_uid != 0 OR parse_error != '') AS wanted
SELECT source_id, count(), countIf(parse_error != ''), countIf(wanted), countIf(class_uid != 0), countIf(late), quantileExactIf(0.5)(off_s, late), `

	formatCountsFrom = `
FROM events WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}
GROUP BY source_id ORDER BY source_id`

	// formatShapes chỉ trả số băm của tên khoá: tên khoá là chữ lấy từ log và không rời kho (T-17).
	formatShapes = `SELECT source_id, arraySort(arrayMap(k -> reinterpretAsInt64(cityHash64(k)), JSONExtractKeys(unmapped_json))) AS shape, count() AS n
FROM events WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')} AND unmapped_json != ''
GROUP BY source_id, shape HAVING notEmpty(shape) ORDER BY n DESC, source_id, shape LIMIT {per:UInt64} BY source_id`
)

// coreColumns là trường OCSF có cột riêng, cùng điều kiện nói dòng có nó. Trường không ở đây được hỏi trong ocsf_json
// hay unmapped_json: đúng như nhau, chỉ chậm hơn.
var coreColumns = map[string]string{
	"user.name":                   "user_name != ''",
	"src_endpoint.ip":             "src_ip != toIPv6('::')",
	"src_endpoint.port":           "src_port != 0",
	"dst_endpoint.ip":             "dst_ip != toIPv6('::')",
	"dst_endpoint.port":           "dst_port != 0",
	"device.hostname":             "device_hostname != ''",
	"process.name":                "process_name != ''",
	"process.cmd_line":            "process_cmd_line != ''",
	"http_request.url.url_string": "http_url != ''",
	"http_response.code":          "http_status != 0",
	"query.hostname":              "dns_query != ''",
}

// FormatCount là số đếm của một nguồn trong một khoảng ingest_time.
type FormatCount struct {
	Source     string
	Events     uint64
	Unparsed   uint64   // có parse_error
	Expected   uint64   // có lớp, hay có parse_error: dòng mà trường cốt lõi được đòi
	Classified uint64   // có lớp
	Skewed     uint64   // giờ ghi trong log lệch giờ nhận quá ngưỡng đã hỏi
	SkewMedian int64    // trung vị độ lệch của các dòng Skewed, tính bằng giây, dương là log ghi giờ sớm hơn thực (tương lai)
	Core       []uint64 // cùng thứ tự với core đã hỏi: số dòng trong Expected có trường đó
	Shapes     []KeyShape
}

// KeyShape là một tập khoá unmapped và số dòng mang đúng tập đó.
type KeyShape struct {
	Keys   []int64 // cityHash64 của tên khoá, đã sắp
	Events uint64
}

// FormatCounts đếm các sự kiện vào kho trong [from, to), một phần tử cho mỗi nguồn có sự kiện, xếp theo tên nguồn. core là
// tên các trường OCSF cần đếm (như khoá core của tệp parser); skew là độ lệch giờ từ đó một dòng được tính là lệch. Chặn
// tới khi kho trả lời; dùng đồng thời được.
func (e *Events) FormatCounts(ctx context.Context, from, to time.Time, core []string, skew time.Duration) ([]FormatCount, error) {
	params := new(chquery.Params)
	params.Time("from", from)
	params.Time("to", to)
	params.Uint("skew", uint64(skew/time.Second)) //nolint:gosec // G115: người gọi đưa một khoảng dương
	var (
		out []FormatCount
		at  = map[string]int{}
		c   FormatCount
		arr []uint64
	)
	sql := formatCountsSelect + coreCounts(core, params) + formatCountsFrom
	dest := []any{&c.Source, &c.Events, &c.Unparsed, &c.Expected, &c.Classified, &c.Skewed, &c.SkewMedian, &arr}
	if err := e.each(ctx, sql, params, dest, func() {
		c.Core = slices.Clone(arr)
		at[c.Source] = len(out)
		out = append(out, c)
	}); err != nil {
		return nil, fmt.Errorf("count the format signals of each source: %w", err)
	}
	var (
		source string
		keys   []int64
		n      uint64
	)
	shapes := new(chquery.Params)
	shapes.Time("from", from)
	shapes.Time("to", to)
	shapes.Uint("per", shapesPerSource)
	if err := e.each(ctx, formatShapes, shapes, []any{&source, &keys, &n}, func() {
		// Nguồn chỉ có ở câu thứ hai là dòng vào kho giữa hai câu với to nằm ở tương lai; người gọi chỉ hỏi khoảng đã
		// khép, nên bỏ qua được.
		if i, ok := at[source]; ok {
			out[i].Shapes = append(out[i].Shapes, KeyShape{Keys: slices.Clone(keys), Events: n})
		}
	}); err != nil {
		return nil, fmt.Errorf("group the unmapped keys of each source: %w", err)
	}
	return out, nil
}

// coreCounts dựng biểu thức mảng đếm từng trường của core trên các dòng được đòi. Tên trường ngoài bảng cột đi vào câu
// bằng tham số, không ghép vào chuỗi SQL, dù nó tới từ tệp parser đã được kiểm.
func coreCounts(core []string, params *chquery.Params) string {
	if len(core) == 0 {
		return "emptyArrayUInt64()"
	}
	n := 0
	// name đặt một tham số chuỗi và trả chỗ đứng của nó trong câu.
	name := func(v string) string {
		p := "c" + strconv.Itoa(n)
		n++
		params.String(p, v)
		return "{" + p + ":String}"
	}
	counts := make([]string, len(core))
	for i, field := range core {
		has, ok := coreColumns[field]
		if key, unmapped := strings.CutPrefix(field, "unmapped."); !ok && unmapped {
			has = "JSONHas(unmapped_json, " + name(key) + ")"
		} else if !ok {
			var path []string
			for part := range strings.SplitSeq(field, ".") {
				path = append(path, name(part))
			}
			has = "JSONHas(ocsf_json, " + strings.Join(path, ", ") + ")"
		}
		counts[i] = "countIf(wanted AND " + has + ")"
	}
	return "[" + strings.Join(counts, ", ") + "]"
}
