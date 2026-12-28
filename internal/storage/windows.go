package storage

import (
	"context"
	"time"

	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này là ba câu mà một lần chạy luật hỏi kho trước khi tính từng cửa sổ (LLD 04 mục 3.9). Chúng
// cùng Scan và Aggregate cài detect.EventStore; detect không import gói này, app nối hai bên.

// Now trả giờ của ClickHouse. ingest_time do máy chủ này đóng dấu, nên khoảng cần xét phải đo bằng
// đồng hồ của nó, và jobs so nó với giờ PostgreSQL để phát hiện lệch. Chặn tới khi có trả lời, hết
// hạn hay ctx bị huỷ.
func (e *Events) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := e.each(ctx, "SELECT now64(3, 'UTC')", nil, []any{&now}, func() {})
	if err != nil {
		return time.Time{}, err
	}
	return now.UTC(), nil
}

// TouchedWindows trả đầu các cửa sổ rộng size, canh theo epoch, có ít nhất một sự kiện nhận vào
// trong khoảng ingest (theo ingest_time), khớp filter và có giờ từ oldest trở đi; xếp tăng dần. size
// phải là số mili giây dương.
//
// Đi từ ingest_time rồi mới ra cửa sổ theo time là cách sự kiện tới muộn vẫn được tính (INV-07):
// cửa sổ của nó được tính lại dù đã qua lâu. filter chỉ đẩy phần đẩy được, nên có thể ra thừa cửa
// sổ; thừa vô hại vì câu của luật vẫn lọc đúng khi tính cửa sổ đó.
func (e *Events) TouchedWindows(ctx context.Context, filter query.Expr, ingest query.TimeRange, oldest time.Time, size time.Duration) ([]time.Time, error) {
	where, params := arrived(filter, ingest, oldest)
	params.Uint("size", uint64(size.Milliseconds())) //nolint:gosec // G115: tệp luật giữ cửa sổ dương
	var (
		start   int64
		windows []time.Time
	)
	err := e.each(ctx, "SELECT DISTINCT intDiv(toUnixTimestamp64Milli(time), {size:Int64}) * {size:Int64} AS w"+
		where+" AND "+timeFrom("oldest")+" ORDER BY w", params, []any{&start},
		func() { windows = append(windows, time.UnixMilli(start).UTC()) })
	if err != nil {
		return nil, err
	}
	return windows, nil
}

// TooOld trả bằng chứng về các sự kiện nhận trong khoảng ingest, khớp filter, nhưng có giờ trước
// oldest: những cửa sổ đó sẽ không được tính, và người gọi ghi chúng thành khoảng hở. Events đếm
// dòng, kể cả bản trùng, vì người gọi chỉ cần biết có hay không; không có thì trả giá trị zero.
// Sources để trống.
func (e *Events) TooOld(ctx context.Context, filter query.Expr, ingest query.TimeRange, oldest time.Time) (query.Evidence, error) {
	where, params := arrived(filter, ingest, oldest)
	var (
		first, last time.Time
		n           uint64
	)
	err := e.each(ctx, "SELECT min(time), max(time), count()"+where+" AND "+timeBefore("oldest"),
		params, []any{&first, &last, &n}, func() {})
	// count() = 0 thì min và max là 1970, không phải giờ của sự kiện nào.
	if err != nil || n == 0 {
		return query.Evidence{}, err
	}
	return query.Evidence{Events: n, First: first.UTC(), Last: last.UTC()}, nil
}

// arrived dựng phần FROM và WHERE chung của TouchedWindows và TooOld, cùng các tham số của nó kể cả
// {oldest}. Hai câu cắt giờ của oldest như nhau, nên mỗi sự kiện rơi đúng vào một trong hai.
//
// Chỉ luật hỏi hai câu này, và luật không đọc tín hiệu: không có điều kiện đó thì một luật lọc rộng tự đánh thức mình
// mỗi lần ghi tín hiệu (LLD 09 mục 3.3).
func arrived(filter query.Expr, ingest query.TimeRange, oldest time.Time) (string, *chquery.Params) {
	var t translator
	cond, _ := t.condition(filter)
	where := " FROM events WHERE ingest_time >= {from:DateTime64(3, 'UTC')} AND ingest_time < {to:DateTime64(3, 'UTC')}" +
		" AND " + notSignal
	t.params.Time("from", ingest.From)
	t.params.Time("to", ingest.To)
	t.params.Time("oldest", oldest)
	if cond != "" {
		where += " AND " + cond
	}
	return where, &t.params
}

// each chạy một câu có ít dòng: chép từng dòng vào dest rồi gọi row. Cùng kỷ luật với Scan: hạn phía
// client, huỷ trước khi Close, lỗi đã phân loại (chạm trần là *query.LimitError), và đọc không xong
// thì trả lỗi chứ không trả phần dở. Kết nối được trả trước khi each về, nên người gọi hỏi câu kế
// được ngay cả khi pool chỉ có một kết nối.
func (e *Events) each(ctx context.Context, sql string, params *chquery.Params, dest []any, row func()) error {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	rows, err := e.client.Query(ctx, sql, params)
	if err != nil {
		cancel()
		return readError(err)
	}
	defer func() {
		cancel()
		_ = rows.Close()
	}()
	for rows.Next() {
		if err := rows.Scan(dest...); err != nil {
			return readError(err)
		}
		row()
	}
	return readError(rows.Err())
}
