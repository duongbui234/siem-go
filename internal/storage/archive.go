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
type Exporter struct{ http *chquery.HTTPClient }

// NewExporter bọc một chquery.HTTPClient đã trỏ vào database của bảng events.
func NewExporter(http *chquery.HTTPClient) *Exporter { return &Exporter{http: http} }

// WriteParquet ghi mọi cột của dải r vào w, mỗi offset đúng một dòng, xếp theo offset, và trả số dòng máy chủ nói nó đã
// gửi. Hai lần gọi trên cùng dữ liệu ra cùng byte. Offset có nhiều dòng thì lấy dòng vào kho sớm nhất: các dòng đó mang
// cùng một sự kiện, chỉ khác giờ vào kho. Lỗi như của chquery.HTTPClient.Parquet.
func (x *Exporter) WriteParquet(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range, w io.Writer) (int64, error) {
	return x.http.Parquet(ctx, "SELECT *"+inRange+" ORDER BY offset, ingest_time LIMIT 1 BY offset", rangeParams(topicID, partition, r), w)
}

// Loader nạp lại tệp Parquet của bản lưu vào một bảng events trống. Chỉ bài khôi phục thử dùng, trên một kho tạm: đường ghi của sản phẩm là
// event-sink.
type Loader struct{ http *chquery.HTTPClient }

// NewLoader bọc một chquery.HTTPClient trỏ vào database của kho tạm, và tắt việc kho tự xoá dòng quá hạn. Bản lưu giữ một năm, còn
// expires_at chỉ vài tuần tới vài tháng: để yên thì ClickHouse xoá những dòng cũ ngay sau khi nạp, và phép đếm báo một tệp lành là thiếu.
func NewLoader(ctx context.Context, http *chquery.HTTPClient) (*Loader, error) {
	if err := http.Exec(ctx, "SYSTEM STOP TTL MERGES events"); err != nil {
		return nil, err
	}
	return &Loader{http: http}, nil
}

// Load nạp một tệp Parquet đọc từ r; r lỗi giữa chừng thì không dòng nào được ghi. Tệp cũ thiếu cột mới thì cột đó lấy giá trị mặc định.
func (l *Loader) Load(ctx context.Context, r io.Reader) error {
	return l.http.Load(ctx, "INSERT INTO events", r)
}
