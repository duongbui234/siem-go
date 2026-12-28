package storage

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này tìm các giờ sự kiện có bản trùng (LLD 08 mục 3.9). Đếm đúng phải bỏ trùng theo event_id, mà gom theo event_id
// cả một ngày thì không kịp; nhưng gần như mọi giờ không có bản trùng nào. Việc nền hỏi ở đây giờ nào có, và đường đếm
// nhanh đếm thẳng dòng ở những giờ còn lại.

const (
	// duplicateClusterRows là số dòng mới tối đa của một cụm giờ mà một câu xét cùng lúc: mã sự kiện của chúng nằm cả
	// trong bộ nhớ của câu. Một giờ nhiều dòng hơn thế vẫn là một cụm.
	duplicateClusterRows = 4_000_000
	// duplicateReach là độ lệch giờ tối đa giữa hai bản của một sự kiện mà câu còn tìm thấy: hai phiên bản parser đọc một
	// dòng theo hai múi giờ lệch nhau nhiều nhất 26 giờ.
	duplicateReach = 26 * time.Hour
	// duplicateTimeout là hạn phía client của một câu xét, dài hơn trần 60 giây đặt cho câu.
	duplicateTimeout = 70 * time.Second
)

// duplicateSettings là trần của một câu xét: chạy cạnh luật và câu tìm nên chỉ 4 luồng và 800 MB, quá 400 MB thì phép gom
// tràn ra đĩa thay vì chết.
const duplicateSettings = " SETTINGS max_memory_usage = 800000000, max_bytes_before_external_group_by = 400000000," +
	" max_threads = 4, max_execution_time = 60"

// newRowsSQL dựng câu đếm, theo giờ sự kiện, các dòng kho nhận trong [since, until), và trong đó có mấy dòng tới muộn:
// giờ sự kiện cũ hơn lúc nhận quá 25 giờ, nghĩa là bản kia của nó có thể có giờ mới hơn nhiều. ranged thì chỉ đếm các giờ
// trong [from, to].
func newRowsSQL(ranged bool) string {
	sql := "SELECT toStartOfHour(time) AS hour, count(), countIf(time < ingest_time - INTERVAL 25 HOUR) FROM events" +
		" WHERE ingest_time >= {since:DateTime64(3, 'UTC')} AND ingest_time < {until:DateTime64(3, 'UTC')} AND " + notSignal
	if ranged {
		sql += " AND toStartOfHour(time) >= toStartOfHour({lo:DateTime64(3, 'UTC')}) AND toStartOfHour(time) <= toStartOfHour({hi:DateTime64(3, 'UTC')})"
	}
	return sql + " GROUP BY hour ORDER BY hour"
}

// hourRows là số dòng mới của một giờ sự kiện.
type hourRows struct {
	hour       time.Time
	rows, late uint64
}

// hourCluster là một dải giờ sự kiện có dòng mới, xét bằng một câu.
type hourCluster struct {
	first, last time.Time // giờ đầu và giờ cuối, cả hai tính vào
	late        bool      // có dòng tới muộn: phải tìm bản kia ở mọi giờ về sau
}

// clusters gộp các giờ, đã xếp tăng dần, thành cụm không quá limit dòng mới.
func clusters(hours []hourRows, limit uint64) []hourCluster {
	var (
		out  []hourCluster
		rows uint64
	)
	for _, h := range hours {
		if len(out) == 0 || rows+h.rows > limit {
			out = append(out, hourCluster{first: h.hour})
			rows = 0
		}
		c := &out[len(out)-1]
		c.last, c.late, rows = h.hour, c.late || h.late > 0, rows+h.rows
	}
	return out
}

// duplicatesSQL dựng câu tìm giờ của những sự kiện có hơn một dòng, trong số sự kiện có dòng mới ở cụm c.
//
// Mọi điều kiện giờ viết trên toStartOfHour(time), đầu của khoá sắp xếp, nên kho chỉ đọc các giờ quanh cụm. Viết trên
// biểu thức đó còn giữ được dòng trước 1970: toStartOfHour chặn chúng về 1970, và giờ được đánh dấu cũng là giờ bị chặn.
func duplicatesSQL(c hourCluster) string {
	const (
		hour  = "toStartOfHour(time)"
		param = ":DateTime64(3, 'UTC')})"
	)
	window := hour + " >= toStartOfHour({from" + param
	if !c.late {
		window += " AND " + hour + " <= toStartOfHour({to" + param
	}
	return "SELECT DISTINCT arrayJoin(hours) AS found FROM (SELECT groupUniqArray(" + hour + ") AS hours FROM events WHERE " + window +
		" AND event_id IN (SELECT event_id FROM events WHERE ingest_time >= {since:DateTime64(3, 'UTC')}" +
		" AND ingest_time < {until:DateTime64(3, 'UTC')} AND " + notSignal + " AND " + hour + " >= toStartOfHour({first" + param +
		" AND " + hour + " <= toStartOfHour({last" + param + ")" +
		" GROUP BY event_id HAVING count() > 1) ORDER BY found"
}

// DuplicateHours trả, tăng dần, các giờ sự kiện của mọi bản của những sự kiện có hơn một dòng và có ít nhất một dòng kho
// nhận từ since. until là giờ kho lúc bắt đầu xét: dòng nhận sau đó chưa được xét, và người gọi lấy nó làm mốc cho lượt
// sau. Lỗi ở bất cứ câu nào thì không trả gì, để người gọi không tiến mốc. Đây là lượt xét của việc nền, có trần riêng.
//
// Hai bản cách nhau quá duplicateReach chỉ được tìm thấy khi bản mới là dòng tới muộn. Dòng không ghi giờ gửi lại sau
// nhiều ngày vì thế có thể lọt, và đường đếm nhanh không bao giờ đếm thẳng loại dòng đó (LLD 08 mục 3.9).
//
// Chặn tới khi các câu xong, hết hạn, hay ctx bị huỷ; gọi đồng thời được.
func (e *Events) DuplicateHours(ctx context.Context, since time.Time) (hours []time.Time, until time.Time, err error) {
	// Một bản sao với hạn dài hơn: câu trên cả tuần dòng mới chạy lâu hơn câu của người tìm.
	slow := &Events{client: e.client, timeout: duplicateTimeout}
	return slow.duplicateHours(ctx, since, nil, duplicateSettings)
}

// duplicateHours là DuplicateHours dưới trần settings, và khi in khác nil thì chỉ tính từ các dòng mới có giờ sự kiện
// trong khoảng đó: bản kia nằm ngoài khoảng thì câu tìm trên khoảng đó không đếm nó, nên không có gì để bỏ.
func (e *Events) duplicateHours(ctx context.Context, since time.Time, in *query.TimeRange, settings string) ([]time.Time, time.Time, error) {
	now, err := e.Now(ctx)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("find duplicate events: %w", err)
	}
	params := new(chquery.Params)
	params.Time("since", since)
	params.Time("until", now)
	if in != nil {
		params.Time("lo", in.From)
		params.Time("hi", in.To)
	}
	var (
		counts []hourRows
		row    hourRows
	)
	sql := newRowsSQL(in != nil) + settings
	if err := e.each(ctx, sql, params, []any{&row.hour, &row.rows, &row.late}, func() { counts = append(counts, row) }); err != nil {
		return nil, time.Time{}, fmt.Errorf("find duplicate events: count new rows: %w", err)
	}
	var hours []time.Time
	for _, c := range clusters(counts, duplicateClusterRows) {
		params := new(chquery.Params)
		params.Time("since", since)
		params.Time("until", now)
		params.Time("first", c.first)
		params.Time("last", c.last)
		params.Time("from", c.first.Add(-duplicateReach))
		if !c.late {
			params.Time("to", c.last.Add(duplicateReach))
		}
		var found time.Time
		if err := e.each(ctx, duplicatesSQL(c)+settings, params, []any{&found}, func() { hours = append(hours, found.UTC()) }); err != nil {
			return nil, time.Time{}, fmt.Errorf("find duplicate events: hours %s to %s: %w",
				c.first.UTC().Format(time.RFC3339), c.last.UTC().Format(time.RFC3339), err)
		}
	}
	// Cửa sổ của hai cụm chồng nhau, nên một giờ có thể được trả hai lần.
	slices.SortFunc(hours, time.Time.Compare)
	return slices.CompactFunc(hours, time.Time.Equal), now, nil
}
