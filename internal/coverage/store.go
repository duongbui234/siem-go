package coverage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
)

// Tệp này là mọi câu SQL lên siem.field_seen (LLD 13 mục 4.1). Việc field-seen ghi bằng siem_app, trang độ phủ đọc bằng
// siem_api. Đồng hồ của việc xoá và đọc là của PostgreSQL; last_seen là giờ vào kho theo ClickHouse, lệch vài phút không
// đổi gì ở thang 24 giờ.

const (
	// kept là tuổi của một dòng trước khi bị xoá. Trang chỉ đọc 24 giờ; bảy ngày để còn xem lại được nguồn vừa im.
	kept = 7 * 24 * time.Hour
	// Window là quãng mà một trường còn được tính là "đang tới".
	Window = 24 * time.Hour
	// maxName trùng CHECK char_length <= 160 của hai cột channel và field.
	maxName = 160

	dropOld = `DELETE FROM siem.field_seen WHERE last_seen < now() - $1::interval`

	seenRows = `unnest($1::text[], $2::text[], $3::bigint[], $4::text[], $5::text[], $6::timestamptz[])
    AS s(source_id, parser, class_uid, channel, field, last_seen)`

	touch = `UPDATE siem.field_seen AS f SET last_seen = greatest(f.last_seen, s.last_seen) FROM ` + seenRows + `
WHERE (f.source_id, f.parser, f.class_uid, f.channel, f.field) = (s.source_id, s.parser, s.class_uid, s.channel, s.field)`

	// add chèn những dòng chưa có, tối đa tới trần $7 của cả bảng, và đếm: bao nhiêu dòng mới, chèn được bao nhiêu. Đếm
	// cả bảng 200.000 dòng năm phút một lần rẻ hơn giữ một bộ đếm riêng phải khớp với việc xoá.
	add = `WITH fresh AS (
    SELECT s.* FROM ` + seenRows + `
    WHERE NOT EXISTS (SELECT 1 FROM siem.field_seen AS f
        WHERE (f.source_id, f.parser, f.class_uid, f.channel, f.field) = (s.source_id, s.parser, s.class_uid, s.channel, s.field))
), put AS (
    INSERT INTO siem.field_seen (source_id, parser, class_uid, channel, field, last_seen)
    SELECT * FROM fresh LIMIT greatest($7::bigint - (SELECT count(*) FROM siem.field_seen), 0)
    RETURNING 1
)
SELECT (SELECT count(*) FROM fresh), (SELECT count(*) FROM put)`

	countRows = `SELECT count(*) FROM siem.field_seen`

	readRecent = `SELECT source_id, parser, class_uid, channel, array_agg(field ORDER BY field), max(last_seen)
FROM siem.field_seen WHERE last_seen >= now() - $1::interval
GROUP BY source_id, parser, class_uid, channel ORDER BY source_id, parser, class_uid, channel`
)

// saved là kết quả của save.
type saved struct {
	rows    int // số dòng của bảng sau lượt ghi
	skipped int // số dòng mới không ghi được vì bảng đã tới trần
}

// save ghi các nhóm vừa thấy trong tx: xoá dòng quá hạn, đẩy last_seen của dòng đã có, chèn dòng mới tới trần maxRows.
// groups không được lặp một bộ (nguồn, parser, lớp, kênh, trường); kho trả đúng như thế. Tên có byte NUL hay dài quá
// trần cột bị bỏ: PostgreSQL từ chối cả câu vì một dòng như vậy, và người gửi log đặt tên khoá, nên một khoá độc sẽ làm
// việc này đứng mãi ở đúng quãng đó.
func save(ctx context.Context, tx pgx.Tx, groups []Group, maxRows int) (saved, error) {
	var (
		sources, parsers, channels, fields []string
		classes                            []int64
		seen                               []time.Time
	)
	for _, g := range groups {
		channel := g.Channel
		if !storable(channel) {
			channel = ""
		}
		for _, f := range g.Fields {
			if !storable(f) {
				continue
			}
			sources, parsers, classes = append(sources, g.SourceID), append(parsers, g.Parser), append(classes, int64(g.Class))
			channels, fields, seen = append(channels, channel), append(fields, f), append(seen, g.LastSeen)
		}
	}
	var out saved
	if _, err := tx.Exec(ctx, dropOld, kept); err != nil {
		return out, fmt.Errorf("drop old seen fields: %w", err)
	}
	if len(fields) > 0 {
		args := []any{sources, parsers, classes, channels, fields, seen}
		if _, err := tx.Exec(ctx, touch, args...); err != nil {
			return out, fmt.Errorf("refresh seen fields: %w", err)
		}
		var fresh, put int
		if err := tx.QueryRow(ctx, add, append(args, maxRows)...).Scan(&fresh, &put); err != nil {
			return out, fmt.Errorf("record seen fields: %w", err)
		}
		out.skipped = fresh - put
	}
	if err := tx.QueryRow(ctx, countRows).Scan(&out.rows); err != nil {
		return out, fmt.Errorf("count seen fields: %w", err)
	}
	return out, nil
}

// storable báo name ghi được vào một cột chữ của bảng: UTF-8 đúng, không byte NUL, không quá trần ký tự. Tên dài hơn
// trần tính bằng byte cũng bị bỏ dù ít ký tự hơn: kho đã chặn theo byte, đây chỉ là lưới cuối.
func storable(name string) bool {
	return len(name) <= maxName && !strings.ContainsRune(name, 0) && strings.ToValidUTF8(name, "") == name
}

// Recent trả các nhóm có trường thấy trong 24 giờ, xếp theo nguồn, parser, lớp, kênh; trang độ phủ gọi mỗi lần mở. db
// chỉ cần quyền đọc bảng. Người gọi lọc theo nguồn người xem được phép.
func Recent(ctx context.Context, db interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
},
) ([]Group, error) {
	rows, err := db.Query(ctx, readRecent, Window)
	if err != nil {
		return nil, fmt.Errorf("read seen fields: %w", err)
	}
	var (
		g     Group
		class int64
		out   []Group
	)
	_, err = pgx.ForEachRow(rows, []any{&g.SourceID, &g.Parser, &class, &g.Channel, &g.Fields, &g.LastSeen}, func() error {
		row := g
		row.Class, row.LastSeen = uint32(class), g.LastSeen.UTC() //nolint:gosec // G115: cột chỉ nhận class_uid UInt32 của kho
		out = append(out, row)
		g.Fields = nil // lượt Scan sau phải cấp mảng mới
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read seen fields: %w", err)
	}
	return out, nil
}

// Stale là độ trễ tối đa của số đo trước khi trang nói "chưa đo". Việc chạy năm phút một lần và dừng trước giờ kho một
// phút, nên một giờ là đã lỡ nhiều nhịp, hay đang đọc bù sau khi mới cài.
const Stale = time.Hour

// Snapshot là những gì trang độ phủ đọc từ PostgreSQL trong một lượt mở.
type Snapshot struct {
	Until  time.Time // việc field-seen đã đọc mọi sự kiện vào kho trước giờ này; zero là chưa đo lần nào
	Groups []Group   // nhóm thấy trong 24 giờ; rỗng khi chưa đo
}

// Fresh báo số đo còn nói về bây giờ.
func (s Snapshot) Fresh(now time.Time) bool { return !s.Until.IsZero() && now.Sub(s.Until) <= Stale }

// Read trả số đo hiện có. Việc field-seen chưa từng chạy xong thì Snapshot rỗng và không lỗi. db chỉ cần quyền đọc
// (role siem_api).
func Read(ctx context.Context, db lease.DB) (Snapshot, error) {
	status, err := lease.ReadStatus(ctx, db, JobName)
	if errors.Is(err, lease.ErrUnknownJob) {
		return Snapshot{}, nil
	}
	if err != nil {
		return Snapshot{}, fmt.Errorf("read the field-seen status: %w", err)
	}
	report, ok := lease.ReportOf[Report](status)
	if !ok {
		return Snapshot{}, nil
	}
	groups, err := Recent(ctx, db)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Until: report.Until, Groups: groups}, nil
}
