package lookup

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tệp này là phần đọc mà việc dò lùi cần (ADR-0062, LLD 14 mục 3.6): bảng danh sách tải nào đang ở bản mấy, và một bản
// bất kỳ còn được giữ, kể cả bản đã bị thay. Câu dọn ở insert và ở wanted giữ đúng những bản đó (heldByRetro).

// FeedVersion là bản đang chạy của một bảng danh sách tải.
type FeedVersion struct {
	Table   string
	Version int64
	Created time.Time // lúc bản này được ghi vào PostgreSQL; dò lùi lấy nó làm khoá cửa sổ của cảnh báo
}

// feedVersions chỉ lấy bảng có trong siem.feed_tables: bảng người vận hành tự nạp không được dò lùi (ADR-0062).
const feedVersions = `SELECT f.name, v.version, v.created_at FROM siem.feed_tables AS f
	JOIN siem.lookups AS l ON l.name = f.name
	JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version
	ORDER BY f.name`

// FeedVersions trả bản đang chạy của mọi bảng danh sách tải đã có bản, xếp theo tên. Bảng chưa nạp lần nào thì vắng.
// Chạy một câu rồi về.
func (s *Store) FeedVersions(ctx context.Context) ([]FeedVersion, error) {
	rows, err := s.db.Query(ctx, feedVersions)
	if err != nil {
		return nil, fmt.Errorf("read the download list tables: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (v FeedVersion, err error) {
		err = row.Scan(&v.Table, &v.Version, &v.Created)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("read the download list tables: %w", err)
	}
	return out, nil
}

// At đọc bản version của bảng name và kiểm lại băm của nó, kể cả khi bản đó đã bị thay. version 0 là "chưa có bản nào":
// trả bảng rỗng mang loại khoá và cột của bản đang chạy, để một câu gắn được vào nó mà không khớp dòng nào. Lỗi
// ErrUnknown khi không có bản đó (đã bị xoá). Đọc và giải một thân tới MaxRows dòng nên mất tới hàng trăm mili giây:
// người gọi nhớ kết quả. Dùng được từ nhiều goroutine khi db của Store dùng được.
func (s *Store) At(ctx context.Context, name string, version int64) (Versioned, error) {
	if version == 0 {
		var kind Kind
		var columns []string
		err := s.db.QueryRow(ctx, `SELECT l.kind, v.columns FROM siem.lookups AS l
			JOIN siem.lookup_versions AS v ON v.name = l.name AND v.version = l.version WHERE l.name = $1`,
			name).Scan(&kind, &columns)
		if errors.Is(err, pgx.ErrNoRows) {
			return Versioned{}, fmt.Errorf("%w %q, or it has no data yet", ErrUnknown, name)
		}
		if err != nil {
			return Versioned{}, fmt.Errorf("read lookup %q: %w", name, err)
		}
		table, err := Empty(name, kind, columns)
		if err != nil {
			return Versioned{}, err
		}
		return Versioned{Table: table}, nil
	}
	table, err := s.version(ctx, name, version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Versioned{}, fmt.Errorf("%w %q version %d: %w", ErrUnknown, name, version, err)
	}
	if err != nil {
		return Versioned{}, err
	}
	return Versioned{Table: table, Number: version}, nil
}
