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

	loadVerified = `SELECT topic_id, partition, first_offset, verified_to, verified_time FROM siem.reconcile_state
ORDER BY topic_id, partition`

	loadExcused = `SELECT from_offset, to_offset, reason FROM siem.reconcile_excused
WHERE topic_id = $1 AND partition = $2 AND to_offset > $3 AND from_offset < $4
ORDER BY from_offset LIMIT $5`

	// Ghi các dải có lý do, trừ phần đã có trong bảng. Phép trừ cần vì khoá chính là đầu dải và siem_app
	// không sửa được dòng cũ: đã có [10, 11) mà chèn [10, 15) thì hoặc lỗi, hoặc (với ON CONFLICT DO
	// NOTHING) mất [11, 15). Trừ xong thì không dải mới nào chung offset với dải cũ, nên không thể trùng
	// khoá. Chỉ đúng khi mỗi lúc một người ghi, và Held.Tx giữ điều đó.
	addExcused = `WITH fresh AS (
    SELECT t, p, why, range_agg(int8range(f, e)) AS found
    FROM unnest($1::text[]::uuid[], $2::integer[], $3::bigint[], $4::bigint[], $5::text[]) AS n (t, p, f, e, why)
    GROUP BY t, p, why
), added AS (
    INSERT INTO siem.reconcile_excused (topic_id, partition, from_offset, to_offset, reason)
    SELECT t, p, lower(r), upper(r), why
    FROM fresh, LATERAL unnest(found - coalesce((
        SELECT range_agg(int8range(from_offset, to_offset)) FROM siem.reconcile_excused
        WHERE topic_id = t AND partition = p AND to_offset > lower(found) AND from_offset < upper(found)
    ), '{}')) AS r
    RETURNING reason, to_offset - from_offset AS n
)
SELECT reason, sum(n)::bigint FROM added GROUP BY reason`

	loadLetterMarks = `SELECT partition, read_to FROM siem.reconcile_dlq WHERE topic_id = $1`

	saveLetterMark = `INSERT INTO siem.reconcile_dlq AS d (topic_id, partition, read_to)
SELECT $1, p, o FROM unnest($2::integer[], $3::bigint[]) AS t (p, o)
ON CONFLICT (topic_id, partition) DO UPDATE SET read_to = greatest(d.read_to, excluded.read_to)`

	// Phần mất hẳn chưa ai xác nhận, và câu xác nhận nó. Cùng dạng kết quả. Không lọc theo topic: topic bị
	// tạo lại thì phần đã mất của topic cũ vẫn là đã mất.
	loadLost = `SELECT topic_id, partition, from_offset, to_offset, count(*) OVER (), (sum(to_offset - from_offset) OVER ())::bigint
FROM siem.reconcile_excused WHERE reason = 'lost' AND acked_at IS NULL
ORDER BY noted_at, partition, from_offset LIMIT $1`
	ackLost = `WITH acked AS (
    UPDATE siem.reconcile_excused SET acked_at = now() WHERE reason = 'lost' AND acked_at IS NULL
    RETURNING topic_id, partition, from_offset, to_offset, noted_at
)
SELECT topic_id, partition, from_offset, to_offset, count(*) OVER (), (sum(to_offset - from_offset) OVER ())::bigint
FROM acked ORDER BY noted_at, partition, from_offset LIMIT $1`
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

// Verified là phần đã đối soát của một partition: mọi offset trong Range có trong kho, hoặc nằm trong
// reconcile_excused.
type Verified struct {
	TopicID   uuid.UUID
	Partition int32
	offsets.Range
	// At: mọi thứ event-sink đã chốt trước giờ này đều nằm trong Range. Zero khi đối soát chưa đuổi kịp lần nào.
	At time.Time
}

// ReadVerified đọc phần đã đối soát của mọi partition, kể cả của topic đã bị xoá: phần của nó vẫn còn trong kho và vẫn
// phải được lưu ra ngoài. Việc xuất bản lưu dùng nó.
func ReadVerified(ctx context.Context, db lease.DB) ([]Verified, error) {
	rows, err := db.Query(ctx, loadVerified)
	if err != nil {
		return nil, fmt.Errorf("read verified offsets: %w", err)
	}
	var (
		v   Verified
		at  *time.Time
		out []Verified
	)
	if _, err := pgx.ForEachRow(rows, []any{&v.TopicID, &v.Partition, &v.From, &v.To, &at}, func() error {
		v.At = time.Time{}
		if at != nil {
			v.At = *at
		}
		out = append(out, v)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read verified offsets: %w", err)
	}
	return out, nil
}

// ReadExcused đọc phần thiếu có lý do của một partition trong dải r, theo từng lý do. Quá limit dải thì chỉ
// đọc limit dải đầu, và covered.To lùi về chỗ dải kế tiếp bắt đầu: trong covered thì kết quả luôn đủ, và
// covered luôn dài hơn 0 nên người gọi vẫn đi tiếp được.
func ReadExcused(ctx context.Context, db lease.DB, topicID uuid.UUID, partition int32, r offsets.Range, limit int) (excused map[Reason]offsets.Set, covered offsets.Range, err error) {
	rows, err := db.Query(ctx, loadExcused, topicID, partition, r.From, r.To, limit+1)
	if err != nil {
		return nil, offsets.Range{}, fmt.Errorf("read excused offsets of partition %d: %w", partition, err)
	}
	type line struct {
		offsets.Range
		Reason Reason
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[line])
	if err != nil {
		return nil, offsets.Range{}, fmt.Errorf("read excused offsets of partition %d: %w", partition, err)
	}
	if len(found) > limit {
		r.To = found[limit].From
		found = found[:limit]
	}
	by := map[Reason][]offsets.Range{}
	for _, l := range found {
		by[l.Reason] = append(by[l.Reason], l.Range)
	}
	excused = make(map[Reason]offsets.Set, len(by))
	for why, rs := range by {
		excused[why] = offsets.NewSet(rs...).Within(r)
	}
	return excused, r, nil
}

// insertNotes ghi những dải có lý do trong giao dịch tx, bỏ phần đã ghi từ trước, và trả số offset thật sự
// thêm vào theo lý do. Các nhóm của ns không được chung offset. Gọi trong Held.Tx.
func insertNotes(ctx context.Context, tx pgx.Tx, ns notes) (map[Reason]int64, error) {
	var (
		topics, reasons []string
		partitions      []int32
		from, to        []int64
	)
	for at, rs := range ns {
		for _, r := range rs {
			topics, partitions, reasons = append(topics, at.topicID.String()), append(partitions, at.partition), append(reasons, string(at.why))
			from, to = append(from, r.From), append(to, r.To)
		}
	}
	added := map[Reason]int64{}
	if len(topics) == 0 {
		return added, nil
	}
	rows, err := tx.Query(ctx, addExcused, topics, partitions, from, to, reasons)
	if err != nil {
		return nil, fmt.Errorf("record excused offsets: %w", err)
	}
	var (
		why Reason
		n   int64
	)
	if _, err := pgx.ForEachRow(rows, []any{&why, &n}, func() error {
		added[why] = n
		return nil
	}); err != nil {
		return nil, fmt.Errorf("record excused offsets: %w", err)
	}
	return added, nil
}

// readLetterMarks đọc topic lỗi mang mã topicID đã được đọc tới đâu; partition chưa đọc lần nào thì vắng.
func readLetterMarks(ctx context.Context, db lease.DB, topicID uuid.UUID) (map[int32]int64, error) {
	rows, err := db.Query(ctx, loadLetterMarks, topicID)
	if err != nil {
		return nil, fmt.Errorf("read dead letter marks: %w", err)
	}
	var (
		id  int32
		to  int64
		out = map[int32]int64{}
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &to}, func() error {
		out[id] = to
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read dead letter marks: %w", err)
	}
	return out, nil
}

// saveLetterMarks ghi chỗ đã đọc tới của topic lỗi, trong cùng giao dịch với lý do lấy từ các thư đó: chết ở
// giữa thì hoặc có cả hai, hoặc không có gì và thư được đọc lại.
func saveLetterMarks(ctx context.Context, tx pgx.Tx, topicID uuid.UUID, readTo map[int32]int64) error {
	ids := slices.Sorted(maps.Keys(readTo))
	to := make([]int64, len(ids))
	for i, id := range ids {
		to[i] = readTo[id]
	}
	if _, err := tx.Exec(ctx, saveLetterMark, topicID, ids, to); err != nil {
		return fmt.Errorf("save dead letter marks: %w", err)
	}
	return nil
}

// Unacked đọc phần mất hẳn mà chưa ai xác nhận. siemctl và chính đối soát dùng nó.
func Unacked(ctx context.Context, db lease.DB) (Losses, error) {
	l, err := losses(ctx, db, loadLost)
	if err != nil {
		return Losses{}, fmt.Errorf("read lost offsets: %w", err)
	}
	return l, nil
}

// Ack ghi rằng người quản trị đã xem mọi phần mất hẳn tới lúc này, và trả đúng những phần vừa được xác
// nhận: có dải mới ghi vào giữa lúc người đó đọc và lúc gõ lệnh thì nó hiện ra ở đây. Cần tài khoản quản
// trị; siem_app không có quyền UPDATE trên bảng này, để ai chiếm được jobs cũng không giấu được một chỗ mất
// (T-46). Dữ liệu không quay lại, chỉ sự cố đóng ở lượt đối soát kế.
func Ack(ctx context.Context, db lease.DB) (Losses, error) {
	l, err := losses(ctx, db, ackLost)
	if err != nil {
		return Losses{}, fmt.Errorf("acknowledge lost offsets: %w", err)
	}
	return l, nil
}

// losses chạy một trong hai câu loadLost, ackLost và gom kết quả.
func losses(ctx context.Context, db lease.DB, sql string) (l Losses, err error) {
	rows, err := db.Query(ctx, sql, shownGaps)
	if err != nil {
		return Losses{}, err
	}
	var one Loss
	_, err = pgx.ForEachRow(rows, []any{&one.TopicID, &one.Partition, &one.From, &one.To, &l.Ranges, &l.Events}, func() error {
		l.First = append(l.First, one)
		return nil
	})
	return l, err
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
