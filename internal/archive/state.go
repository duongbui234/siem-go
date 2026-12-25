package archive

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Tệp này là mọi câu SQL lên bảng siem.archive_files (LLD 05 mục 4.1).

const (
	// Đầu dải tăng dần nên dòng có đầu dải lớn nhất cũng là dòng có cuối dải lớn nhất, và khoá chính tìm ra nó ngay.
	loadEnds = `SELECT DISTINCT ON (topic_id, partition) topic_id, partition, to_offset FROM siem.archive_files
ORDER BY topic_id, partition, from_offset DESC`

	addFile = `INSERT INTO siem.archive_files
    (topic_id, partition, from_offset, to_offset, key, version_id, row_count, bytes, sha256_plain, sha256_stored, min_time, max_time)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`

	sumFiles = `SELECT count(*), coalesce(sum(row_count), 0)::bigint, coalesce(sum(bytes), 0)::bigint FROM siem.archive_files`
)

// pending trả phần đã đối soát mà chưa có trong bản lưu của từng partition: From của kết quả là chỗ bản lưu dừng. Partition
// đã đuổi kịp vẫn có mặt, với From bằng To, vì giờ đối soát của nó vẫn nói lên bản lưu đã tới đâu.
func pending(ctx context.Context, db lease.DB) ([]reconcile.Verified, error) {
	parts, err := reconcile.ReadVerified(ctx, db)
	if err != nil {
		return nil, err
	}
	type owner struct {
		topicID   uuid.UUID
		partition int32
	}
	rows, err := db.Query(ctx, loadEnds)
	if err != nil {
		return nil, fmt.Errorf("read archived ranges: %w", err)
	}
	var (
		o    owner
		to   int64
		ends = map[owner]int64{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&o.topicID, &o.partition, &to}, func() error {
		ends[o] = to
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read archived ranges: %w", err)
	}
	for i, p := range parts {
		if to, ok := ends[owner{p.TopicID, p.Partition}]; ok {
			parts[i].From = to
		}
	}
	return parts, nil
}

// insertFile ghi nhận f trong giao dịch tx. Gọi trong Held.Tx: bản khác đã nhận quyền thì không ghi gì.
func insertFile(ctx context.Context, tx pgx.Tx, f File) error {
	if _, err := tx.Exec(ctx, addFile, f.TopicID, f.Partition, f.From, f.To, f.Key, f.VersionID, f.Rows, f.Bytes,
		f.SHA256Plain[:], f.SHA256Stored[:], known(f.MinTime), known(f.MaxTime)); err != nil {
		return fmt.Errorf("record archived file %q: %w", f.Key, err)
	}
	return nil
}

// known đổi giờ zero thành NULL.
func known(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Totals là cỡ của cả bản lưu.
type Totals struct {
	Files, Rows, Bytes int64
}

// ReadTotals đếm mọi tệp đã ghi nhận.
func ReadTotals(ctx context.Context, db lease.DB) (t Totals, err error) {
	if err := db.QueryRow(ctx, sumFiles).Scan(&t.Files, &t.Rows, &t.Bytes); err != nil {
		return Totals{}, fmt.Errorf("read archive totals: %w", err)
	}
	return t, nil
}

// Behind là số offset đã đối soát mà chưa có trong bản lưu.
func Behind(ctx context.Context, db lease.DB) (int64, error) {
	parts, err := pending(ctx, db)
	if err != nil {
		return 0, err
	}
	n := int64(0)
	for _, p := range parts {
		n += offsets.Range{From: p.From, To: p.To}.Len()
	}
	return n, nil
}
