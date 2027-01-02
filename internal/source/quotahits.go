package source

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Số lần chạm hạn mức (siem.quota_hits, LLD 15b mục 3.9): ingest đếm trong bộ nhớ, app ghi bằng siem_app, việc quota-check
// của jobs đọc vài phút gần nhất, trang nguồn đọc cả ngày.

// quotaHitsKeep là thời gian giữ số lần chạm, đúng quãng mà trang nguồn nhìn lại.
const quotaHitsKeep = 24 * time.Hour

// QuotaHit là số lần chạm của một nguồn ở một cửa kể từ lần ghi trước, cùng nghĩa với ingest.QuotaHit. Không mang giờ:
// phút do PostgreSQL đặt lúc ghi.
type QuotaHit struct {
	Source, Door  string // Door: "http", "syslog" hay "udp"
	Hits, Dropped int64
}

// QuotaRecent là số lần chạm của một nguồn trong vài phút gần nhất, cho việc quota-check.
type QuotaRecent struct {
	Source       string
	Limit        int64 // hạn mức hiện tại, byte mỗi giây
	HTTP, Syslog int64 // số lần chạm
	Dropped      int64 // gói UDP đã mất
}

// QuotaCount là tổng số lần chạm và số gói UDP đã mất của một nguồn.
type QuotaCount struct{ Hits, Dropped int64 }

// AddQuotaHits cộng hits vào phút hiện tại của PostgreSQL, dưới tên bản ingest instance, rồi xoá dòng quá 24 giờ. hits không
// được có hai phần tử cùng nguồn cùng cửa. Rỗng thì không mở giao dịch nào. Lỗi thì không phần nào được ghi, trừ
// pgdb.ErrCommitUnknown: ghi lại có thể cộng hai lần, chấp nhận được vì đây là số để báo, không để đối soát.
func (s *Store) AddQuotaHits(ctx context.Context, instance string, hits []QuotaHit) error {
	if len(hits) == 0 {
		return nil
	}
	n := len(hits)
	sources, doors := make([]string, n), make([]string, n)
	counts, dropped := make([]int64, n), make([]int64, n)
	for i, h := range hits {
		sources[i], doors[i], counts[i], dropped[i] = h.Source, h.Door, h.Hits, h.Dropped
	}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		// ORDER BY: hai bản ingest ghi cùng lúc khoá dòng theo cùng một thứ tự, nên không khoá chéo nhau.
		if _, err := tx.Exec(ctx, `INSERT INTO siem.quota_hits AS q (instance, source_id, door, minute, hits, dropped)
			SELECT $1, s, d, date_trunc('minute', now()), h, x
			FROM unnest($2::text[], $3::text[], $4::bigint[], $5::bigint[]) AS t(s, d, h, x) ORDER BY s, d
			ON CONFLICT (source_id, minute, door, instance)
			DO UPDATE SET hits = q.hits + excluded.hits, dropped = q.dropped + excluded.dropped`,
			instance, sources, doors, counts, dropped); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM siem.quota_hits WHERE minute < now() - $1::interval", quotaHitsKeep)
		return err
	})
	if err != nil {
		return fmt.Errorf("add quota hits: %w", err)
	}
	return nil
}

// RecentQuotaHits trả các nguồn đã chạm hạn mức trong quãng within vừa qua theo giờ của PostgreSQL, xếp theo tên. Nguồn
// không còn trong siem.sources thì không có trong kết quả.
func (s *Store) RecentQuotaHits(ctx context.Context, within time.Duration) ([]QuotaRecent, error) {
	// Nguồn chỉ chạm ở một cửa thì FILTER của cửa kia không có dòng nào và sum ra NULL.
	rows, err := s.db.Query(ctx, `SELECT h.source_id, s.max_bytes_per_second,
			coalesce(sum(h.hits) FILTER (WHERE h.door = 'http'), 0)::bigint,
			coalesce(sum(h.hits) FILTER (WHERE h.door = 'syslog'), 0)::bigint,
			sum(h.dropped)::bigint
		FROM siem.quota_hits AS h JOIN siem.sources AS s USING (source_id)
		WHERE h.minute >= now() - $1::interval
		GROUP BY h.source_id, s.max_bytes_per_second ORDER BY h.source_id`, within)
	if err != nil {
		return nil, fmt.Errorf("read quota hits: %w", err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[QuotaRecent])
	if err != nil {
		return nil, fmt.Errorf("read quota hits: %w", err)
	}
	return out, nil
}

// QuotaHitsDay trả tổng 24 giờ của mỗi nguồn; nguồn không chạm lần nào thì vắng mặt.
func (s *Store) QuotaHitsDay(ctx context.Context) (map[string]QuotaCount, error) {
	rows, err := s.db.Query(ctx, `SELECT source_id, sum(hits)::bigint, sum(dropped)::bigint FROM siem.quota_hits
		WHERE minute >= now() - $1::interval GROUP BY source_id`, quotaHitsKeep)
	if err != nil {
		return nil, fmt.Errorf("read quota hits: %w", err)
	}
	out := map[string]QuotaCount{}
	var (
		id string
		c  QuotaCount
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &c.Hits, &c.Dropped}, func() error {
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read quota hits: %w", err)
	}
	return out, nil
}
