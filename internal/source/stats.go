package source

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Số lô theo nguồn và theo ngày UTC, cho trang nguồn (LLD 09 mục 3.10). ingest đếm, app ghi, api đọc.

// statsKept là số ngày giữ số lô.
const statsKept = 30

// BatchCount là số lô HTTP của một nguồn, và trong đó bao nhiêu lô không có Idempotency-Key.
type BatchCount struct{ Batches, Unnamed int64 }

// AddBatches cộng counts vào dòng của ngày hôm nay (giờ PostgreSQL, UTC), và bỏ dòng cũ hơn statsKept ngày. counts rỗng
// thì không làm gì. Chạy bằng siem_app được. Lỗi pgdb.ErrCommitUnknown: ghi lại có thể cộng hai lần, chấp nhận được vì
// đây là số để hiển thị.
func (s *Store) AddBatches(ctx context.Context, counts map[string]BatchCount) error {
	if len(counts) == 0 {
		return nil
	}
	ids := make([]string, 0, len(counts))
	batches, unnamed := make([]int64, 0, len(counts)), make([]int64, 0, len(counts))
	for id, c := range counts {
		ids, batches, unnamed = append(ids, id), append(batches, c.Batches), append(unnamed, c.Unnamed)
	}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO siem.source_stats AS s (source_id, day, batches, unnamed)
			SELECT id, (now() AT TIME ZONE 'utc')::date, b, u FROM unnest($1::text[], $2::bigint[], $3::bigint[]) AS t(id, b, u)
			ORDER BY id
			ON CONFLICT (source_id, day) DO UPDATE SET batches = s.batches + excluded.batches, unnamed = s.unnamed + excluded.unnamed`,
			ids, batches, unnamed); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM siem.source_stats WHERE day <= (now() AT TIME ZONE 'utc')::date - $1::integer", statsKept)
		return err
	})
	if err != nil {
		return fmt.Errorf("add batch counts: %w", err)
	}
	return nil
}

// Batches trả số lô của mỗi nguồn trong days ngày gần nhất, kể cả hôm nay; nguồn không gửi lô nào thì vắng mặt.
func (s *Store) Batches(ctx context.Context, days int) (map[string]BatchCount, error) {
	rows, err := s.db.Query(ctx, `SELECT source_id, sum(batches)::bigint, sum(unnamed)::bigint FROM siem.source_stats
		WHERE day > (now() AT TIME ZONE 'utc')::date - $1::integer GROUP BY source_id`, days)
	if err != nil {
		return nil, fmt.Errorf("read batch counts: %w", err)
	}
	out := map[string]BatchCount{}
	var (
		id string
		c  BatchCount
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &c.Batches, &c.Unnamed}, func() error {
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read batch counts: %w", err)
	}
	return out, nil
}

// SkipCount là số dòng của một nguồn mà parser cố ý không giữ: bước drop và bước sample.
type SkipCount struct{ Dropped, Sampled int64 }

// AddSkips cộng counts vào dòng của ngày hôm nay (giờ PostgreSQL, UTC), và bỏ dòng cũ hơn statsKept ngày. counts rỗng thì
// không làm gì. Chạy bằng siem_app được. Lỗi pgdb.ErrCommitUnknown: ghi lại có thể cộng hai lần, chấp nhận được vì đây là
// số để hiển thị.
func (s *Store) AddSkips(ctx context.Context, counts map[string]SkipCount) error {
	if len(counts) == 0 {
		return nil
	}
	ids := make([]string, 0, len(counts))
	dropped, sampled := make([]int64, 0, len(counts)), make([]int64, 0, len(counts))
	for id, c := range counts {
		ids, dropped, sampled = append(ids, id), append(dropped, c.Dropped), append(sampled, c.Sampled)
	}
	err := s.transact(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO siem.source_stats AS s (source_id, day, dropped, sampled)
			SELECT id, (now() AT TIME ZONE 'utc')::date, d, m FROM unnest($1::text[], $2::bigint[], $3::bigint[]) AS t(id, d, m)
			ORDER BY id
			ON CONFLICT (source_id, day) DO UPDATE SET dropped = s.dropped + excluded.dropped, sampled = s.sampled + excluded.sampled`,
			ids, dropped, sampled); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM siem.source_stats WHERE day <= (now() AT TIME ZONE 'utc')::date - $1::integer", statsKept)
		return err
	})
	if err != nil {
		return fmt.Errorf("add skipped line counts: %w", err)
	}
	return nil
}

// Skips trả số dòng bị bỏ của mỗi nguồn trong days ngày gần nhất, kể cả hôm nay; nguồn không bỏ dòng nào thì vắng mặt.
func (s *Store) Skips(ctx context.Context, days int) (map[string]SkipCount, error) {
	rows, err := s.db.Query(ctx, `SELECT source_id, sum(dropped)::bigint, sum(sampled)::bigint FROM siem.source_stats
		WHERE day > (now() AT TIME ZONE 'utc')::date - $1::integer GROUP BY source_id HAVING sum(dropped) + sum(sampled) > 0`, days)
	if err != nil {
		return nil, fmt.Errorf("read skipped line counts: %w", err)
	}
	out := map[string]SkipCount{}
	var (
		id string
		c  SkipCount
	)
	if _, err := pgx.ForEachRow(rows, []any{&id, &c.Dropped, &c.Sampled}, func() error {
		out[id] = c
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read skipped line counts: %w", err)
	}
	return out, nil
}
