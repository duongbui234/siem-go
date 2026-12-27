package search

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
)

// Dọn (LLD 08 mục 3.2): mỗi bản api chạy cùng các câu này theo nhịp Limits.SweepEvery. Không cần bầu một bản làm việc
// này: câu nào cũng lặp lại vô hại, và hai bản chạy cùng lúc thì bản sau không còn gì để làm.

// resultsLock là khoá advisory mà việc ép trần tổng kết quả giữ, để hai câu xong cùng lúc không cùng tính trên một
// tổng cũ: "siem" "rslt".
const resultsLock int64 = 0x7369656d_72736c74

// reclaimSQL thu lại câu mà quyền chạy đã hết hạn, tức bản api chạy nó đã chết hay mất PostgreSQL. Câu có lời huỷ thì
// thành canceled; đã chạy hai lần thì thôi; còn lại về hàng chờ.
const reclaimSQL = `UPDATE siem.searches SET
    state = CASE WHEN cancel_requested THEN 'canceled' WHEN attempts >= 2 THEN 'failed' ELSE 'queued' END,
    error_code = CASE WHEN NOT cancel_requested AND attempts >= 2 THEN $1 ELSE '' END,
    error_detail = CASE WHEN NOT cancel_requested AND attempts >= 2 THEN $2 ELSE '' END,
    finished_at = CASE WHEN cancel_requested OR attempts >= 2 THEN now() END,
    lease = NULL, lease_until = NULL
WHERE state = 'running' AND lease_until < now()
RETURNING search_id, state`

// expireSQL xoá kết quả xong trước $1, và khi tổng vượt $2 byte thì xoá tiếp từ cái cũ nhất. Tổng cộng dồn từ mới tới
// cũ, nên câu vừa xong chỉ bị đẩy khi một mình nó đã quá trần.
const expireSQL = `WITH doomed AS (
    SELECT search_id FROM (
        SELECT search_id, finished_at, sum(result_bytes) OVER (ORDER BY finished_at DESC, search_id) AS total
        FROM siem.searches WHERE state = 'done') s
    WHERE finished_at < $1 OR total > $2
), gone AS (DELETE FROM siem.search_results WHERE search_id IN (SELECT search_id FROM doomed))
UPDATE siem.searches SET state = 'expired' WHERE state = 'done' AND search_id IN (SELECT search_id FROM doomed)`

// forgetSQL xoá dòng của những câu đã kết thúc và đặt trước $1. Nguyên văn câu vẫn còn ở nhật ký kiểm toán.
const forgetSQL = `DELETE FROM siem.searches WHERE created_at < $1 AND state NOT IN ('queued', 'running')`

// execer là phần chung của pool và giao dịch mà expire cần.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// expire ép hạn giữ và trần tổng. db phải đang giữ resultsLock trong một giao dịch.
func (s *Service) expire(ctx context.Context, db execer) error {
	if _, err := db.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", resultsLock); err != nil {
		return fmt.Errorf("lock the search results: %w", err)
	}
	if _, err := db.Exec(ctx, expireSQL, s.now().Add(-s.cfg.Limits.Retain), s.cfg.Limits.TotalBytes); err != nil {
		return fmt.Errorf("expire search results: %w", err)
	}
	return nil
}

// reclaim thu lại các câu có quyền chạy đã hết hạn và ghi log, số đo cho từng câu.
func (s *Service) reclaim(ctx context.Context) error {
	rows, err := s.cfg.DB.Query(ctx, reclaimSQL, CodeRunnerLost, "The search was interrupted twice while running: run it again")
	if err != nil {
		return fmt.Errorf("reclaim searches: %w", err)
	}
	var id string
	var state State
	_, err = pgx.ForEachRow(rows, []any{&id, &state}, func() error {
		reason := ""
		if state == Failed {
			reason = CodeRunnerLost
		}
		if state != Queued {
			s.m.total.WithLabelValues(string(state), reason).Inc()
		}
		s.cfg.Log.WarnContext(ctx, "search lease expired", logging.KeySearchID, id, logging.KeyState, string(state))
		return nil
	})
	if err != nil {
		return fmt.Errorf("reclaim searches: %w", err)
	}
	return nil
}

// sweep chạy một lượt dọn: thu quyền hết hạn, ép hạn giữ và trần kết quả, xoá dòng cũ. Một việc hỏng thì bỏ cả phần
// còn lại của lượt: chúng cùng một kho, và lượt sau làm lại.
func (s *Service) sweep(ctx context.Context) error {
	if err := s.reclaim(ctx); err != nil {
		return err
	}
	if err := pgdb.Transact(ctx, s.cfg.DB, func(tx pgx.Tx) error { return s.expire(ctx, tx) }); err != nil {
		return err
	}
	if _, err := s.cfg.DB.Exec(ctx, forgetSQL, s.now().Add(-s.cfg.Limits.RowsRetain)); err != nil {
		return fmt.Errorf("delete old searches: %w", err)
	}
	return nil
}
