package source

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Số gói của cửa syslog UDP (siem.udp_counts, LLD 10 mục 3.11, ticket 58): mỗi bản ingest ghi ba số theo phút, việc nền
// đọc tổng của vài phút gần nhất để xét tỉ lệ mất. Đặt ở gói source vì đó là số đo của nguồn syslog theo địa chỉ, như
// địa chỉ lạ; một gói viết SQL cho một bảng.

// UDPCountsKeep là thời gian giữ số theo phút. Đủ để nhìn lại một tuần khi điều tra mất log, và giữ bảng ở cỡ biết trước:
// khoảng 10.000 dòng mỗi bản ingest.
const UDPCountsKeep = 7 * 24 * time.Hour

// UDPCount là số gói của một bản ingest trong một phút. Ba số có cùng nghĩa như ingest.UDPMinute.
type UDPCount struct {
	Minute        time.Time // đầu phút
	Received      int64     // đã đọc khỏi socket
	QueueDropped  int64     // đã đọc mà không vào được ingest.raw
	KernelDropped int64     // nhân bỏ trước khi đọc
}

// UDPTotal là tổng ba số của một bản ingest trong một cửa sổ.
type UDPTotal struct {
	Instance      string
	Received      int64
	QueueDropped  int64
	KernelDropped int64
}

// AddUDPCounts cộng counts vào dòng (instance, phút) của bản ingest instance, rồi xoá dòng cũ hơn UDPCountsKeep. Cộng
// chứ không đè: một phút được ghi làm hai lần khi vòng ghi rơi giữa phút, và hai tiến trình trùng tên vẫn không mất số.
// counts không được có hai phần tử cùng phút. Danh sách rỗng thì không làm gì. Lỗi thì không phần nào được ghi.
func (s *Store) AddUDPCounts(ctx context.Context, instance string, counts []UDPCount) error {
	if len(counts) == 0 {
		return nil
	}
	n := len(counts)
	minutes := make([]time.Time, n)
	received, queue, kernel := make([]int64, n), make([]int64, n), make([]int64, n)
	for i, c := range counts {
		minutes[i], received[i], queue[i], kernel[i] = c.Minute, c.Received, c.QueueDropped, c.KernelDropped
	}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO siem.udp_counts AS u (instance, minute, received, queue_dropped, kernel_dropped)
			SELECT $1, m, r, q, k FROM unnest($2::timestamptz[], $3::bigint[], $4::bigint[], $5::bigint[]) AS t(m, r, q, k)
			ORDER BY m
			ON CONFLICT (instance, minute) DO UPDATE SET received = u.received + excluded.received,
				queue_dropped = u.queue_dropped + excluded.queue_dropped,
				kernel_dropped = u.kernel_dropped + excluded.kernel_dropped`,
			instance, minutes, received, queue, kernel); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM siem.udp_counts WHERE minute < now() - $1::interval`, UDPCountsKeep)
		return err
	})
	if err != nil {
		return fmt.Errorf("add udp counts: %w", err)
	}
	return nil
}

// UDPTotals trả tổng theo bản ingest của các phút bắt đầu trong [since, until), xếp theo tên bản. Bản không có phút nào
// trong cửa sổ thì không có trong kết quả.
func (s *Store) UDPTotals(ctx context.Context, since, until time.Time) ([]UDPTotal, error) {
	rows, err := s.db.Query(ctx, `SELECT instance, sum(received)::bigint, sum(queue_dropped)::bigint, sum(kernel_dropped)::bigint
		FROM siem.udp_counts WHERE minute >= $1 AND minute < $2 GROUP BY instance ORDER BY instance`, since, until)
	if err != nil {
		return nil, fmt.Errorf("read udp counts: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[UDPTotal])
	if err != nil {
		return nil, fmt.Errorf("read udp counts: %w", err)
	}
	return out, nil
}
