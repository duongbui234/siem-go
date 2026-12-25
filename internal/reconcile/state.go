package reconcile

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Tệp này là mọi câu SQL lên ba bảng reconcile_* (LLD 05 mục 4.1). Mã topic đi vào bằng uuid.UUID chứ không
// phải [16]byte: ở chế độ exec của pgx (cần khi đứng sau một bộ gộp kết nối) chỉ kiểu đó mã hoá được.

const (
	loadMarks = `SELECT partition, first_offset, verified_to, sweep_to FROM siem.reconcile_state WHERE topic_id = $1`

	// greatest: mốc không bao giờ lùi, kể cả khi mã phía trên tính sai. verified_time NULL là lượt này
	// chưa kiểm tới nơi, nên giữ giờ cũ. $7 nói lượt này có quay vòng hay không: NULL ở sweep_to là một giá
	// trị có nghĩa (quay lại từ đầu) nên không dùng coalesce được.
	saveMark = `INSERT INTO siem.reconcile_state AS s (topic_id, partition, first_offset, verified_to, verified_time, sweep_to)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (topic_id, partition) DO UPDATE SET
    verified_to = greatest(s.verified_to, excluded.verified_to),
    verified_time = coalesce(excluded.verified_time, s.verified_time),
    sweep_to = CASE WHEN $7 THEN excluded.sweep_to ELSE s.sweep_to END`

	// Lấy số lần đọc bù kế tiếp của nhiều partition. Partition chưa có dòng trạng thái thì tạo, ở mốc đầu của
	// nó: chỗ thiếu có thể bị thấy ngay ở lượt đầu, trước khi mốc được ghi lần nào.
	bumpRefills = `INSERT INTO siem.reconcile_state AS s (topic_id, partition, first_offset, verified_to, refills)
SELECT $1, p, f, f, 1 FROM unnest($2::integer[], $3::bigint[]) AS t (p, f)
ON CONFLICT (topic_id, partition) DO UPDATE SET refills = s.refills + 1
RETURNING partition, refills`

	loadExcused = `SELECT from_offset, to_offset FROM siem.reconcile_excused
WHERE topic_id = $1 AND partition = $2 AND to_offset > $3 AND from_offset < $4
ORDER BY from_offset LIMIT $5`
)

// mark là mốc đối soát của một partition.
type mark struct {
	first    int64  // offset đầu tiên được đối soát
	verified int64  // dưới số này đã kiểm ít nhất một lần
	sweepTo  *int64 // phần cũ đang quay vòng tới đây; nil là từ đầu
}

// readMarks đọc mốc của mọi partition của một topic; partition chưa kiểm lần nào thì vắng.
func readMarks(ctx context.Context, db lease.DB, topicID uuid.UUID) (map[int32]mark, error) {
	rows, err := db.Query(ctx, loadMarks, topicID)
	if err != nil {
		return nil, fmt.Errorf("read reconcile marks: %w", err)
	}
	var (
		id  int32
		m   mark
		out = map[int32]mark{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &m.first, &m.verified, &m.sweepTo}, func() error {
		out[id] = m
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read reconcile marks: %w", err)
	}
	return out, nil
}

// readExcused đọc phần thiếu có lý do của một partition trong dải r, đã hợp lại. Quá limit dải thì chỉ đọc
// limit dải đầu, và covered.To lùi về chỗ dải kế tiếp bắt đầu: trong covered thì kết quả luôn đủ, và
// covered luôn dài hơn 0 nên người gọi vẫn đi tiếp được.
func readExcused(ctx context.Context, db lease.DB, topicID uuid.UUID, partition int32, r offsets.Range, limit int) (excused offsets.Set, covered offsets.Range, err error) {
	rows, err := db.Query(ctx, loadExcused, topicID, partition, r.From, r.To, limit+1)
	if err != nil {
		return offsets.Set{}, offsets.Range{}, fmt.Errorf("read excused offsets of partition %d: %w", partition, err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[offsets.Range])
	if err != nil {
		return offsets.Set{}, offsets.Range{}, fmt.Errorf("read excused offsets of partition %d: %w", partition, err)
	}
	if len(found) > limit {
		r.To = found[limit].From
		found = found[:limit]
	}
	return offsets.NewSet(found...).Within(r), r, nil
}

// progress là phần của mốc mà một lượt ghi lại.
type progress struct {
	partition    int32
	first        int64
	verified     int64
	verifiedTime *time.Time // nil: chưa kiểm tới offset đã chốt, giữ giờ cũ
	sweepTo      *int64
	swept        bool
}

// write ghi mốc của mọi partition trong giao dịch tx, một lần gửi.
func write(ctx context.Context, tx pgx.Tx, topicID uuid.UUID, ps []progress) error {
	var b pgx.Batch
	for _, p := range ps {
		b.Queue(saveMark, topicID, p.partition, p.first, p.verified, p.verifiedTime, p.sweepTo, p.swept)
	}
	if err := tx.SendBatch(ctx, &b).Close(); err != nil {
		return fmt.Errorf("save reconcile marks: %w", err)
	}
	return nil
}

// nextRefills tăng số lần đọc bù của các partition trong first và trả số mới, chưa lượt nào dùng. first là
// offset đầu tiên được đối soát của từng partition.
func nextRefills(ctx context.Context, tx pgx.Tx, topicID uuid.UUID, first map[int32]int64) (map[int32]uint32, error) {
	ids := slices.Sorted(maps.Keys(first))
	from := make([]int64, len(ids))
	for i, id := range ids {
		from[i] = first[id]
	}
	rows, err := tx.Query(ctx, bumpRefills, topicID, ids, from)
	if err != nil {
		return nil, fmt.Errorf("take refill numbers: %w", err)
	}
	var (
		id  int32
		n   uint32
		out = make(map[int32]uint32, len(ids))
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &n}, func() error {
		out[id] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("take refill numbers: %w", err)
	}
	return out, nil
}
