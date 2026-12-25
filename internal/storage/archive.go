package storage

import (
	"context"
	"io"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Tệp này là hai câu mà việc xuất bản lưu hỏi kho (LLD 05 mục 3.11): một dải offset gồm những gì, và cả dải đó dưới
// dạng tệp Parquet.

// inRange chọn mọi dòng của một dải offset ở một partition. idx_offset cắt được khối con.
const inRange = ` FROM events WHERE topic_id = {t:UUID} AND partition = {p:UInt16} AND offset >= {f:UInt64} AND offset < {e:UInt64}`

// rangeParams đặt các tham số mà inRange cần.
func rangeParams(topicID [16]byte, partition int32, r offsets.Range) *chquery.Params {
	p := new(chquery.Params)
	p.UUID("t", topicID)
	p.Uint("p", uint64(partition)) //nolint:gosec // G115: số partition và offset của Kafka không âm
	p.Uint("f", uint64(r.From))    //nolint:gosec // G115: như trên
	p.Uint("e", uint64(r.To))      //nolint:gosec // G115: như trên
	return p
}

// Stretch là tóm tắt một dải offset trong kho. Dải không có dòng nào thì mọi trường là zero.
type Stretch struct {
	Offsets  int64 // số offset khác nhau, cũng là số dòng của tệp Parquet
	EventIDs int64 // số event_id khác nhau; ít hơn Offsets khi một sự kiện được ghi vào Kafka hai lần
	// Giờ của sự kiện do log khai, hai đầu.
	MinTime, MaxTime time.Time
	MinReceived      time.Time // giờ cửa nhận nhận dòng sớm nhất
	MaxIngest        time.Time // giờ dòng muộn nhất vào kho
}

// Summarize tóm tắt dải r. Đếm offset khác nhau chứ không đếm dòng, vì gửi lại sau khi chết tạo dòng trùng. Lỗi của kho
// như của Scan.
func (e *Events) Summarize(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range) (Stretch, error) {
	var (
		s        Stretch
		off, ids uint64
	)
	err := e.each(ctx, "SELECT groupBitmap(offset), uniqExact(event_id), min(time), max(time), min(received_at), max(ingest_time)"+inRange,
		rangeParams(topicID, partition, r), []any{&off, &ids, &s.MinTime, &s.MaxTime, &s.MinReceived, &s.MaxIngest}, func() {})
	if err != nil {
		return Stretch{}, err
	}
	if off == 0 {
		return Stretch{}, nil // ClickHouse trả 1970 cho min và max của không dòng nào
	}
	s.Offsets, s.EventIDs = int64(off), int64(ids) //nolint:gosec // G115: không vượt độ dài dải
	return s, nil
}

// Exporter lấy cả một dải của bảng events dưới dạng tệp Parquet.
type Exporter struct{ http *chquery.Exporter }

// NewExporter bọc một chquery.Exporter đã trỏ vào database của bảng events.
func NewExporter(http *chquery.Exporter) *Exporter { return &Exporter{http: http} }

// WriteParquet ghi mọi cột của dải r vào w, mỗi offset đúng một dòng, xếp theo offset, và trả số dòng máy chủ nói nó đã
// gửi. Hai lần gọi trên cùng dữ liệu ra cùng byte. Offset có nhiều dòng thì lấy dòng vào kho sớm nhất: các dòng đó mang
// cùng một sự kiện, chỉ khác giờ vào kho. Lỗi như của chquery.Exporter.Parquet.
func (x *Exporter) WriteParquet(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range, w io.Writer) (int64, error) {
	return x.http.Parquet(ctx, "SELECT *"+inRange+" ORDER BY offset, ingest_time LIMIT 1 BY offset", rangeParams(topicID, partition, r), w)
}
