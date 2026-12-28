-- Sức khoẻ của luật (LLD 09 mục 3.8): jobs ghi vào dòng trạng thái, api đọc. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.rule_state
    ADD COLUMN IF NOT EXISTS last_run_at    timestamptz,
    ADD COLUMN IF NOT EXISTS last_match_at  timestamptz,
    ADD COLUMN IF NOT EXISTS error_since    timestamptz, -- NULL: lần chạy gần nhất không hỏng
    ADD COLUMN IF NOT EXISTS partial_at     timestamptz,
    ADD COLUMN IF NOT EXISTS matches        bigint NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS empty_entities bigint NOT NULL DEFAULT 0;
GRANT SELECT ON siem.rule_state, siem.rule_gaps TO siem_api;

-- Loại lỗi đổi tên cho khớp danh sách đóng. Dòng ghi bằng tên cũ được đổi luôn, để người đọc chỉ gặp một bộ tên.
UPDATE siem.rule_state SET last_error = CASE last_error
    WHEN 'limit' THEN 'limit-rows' WHEN 'memory' THEN 'limit-memory' WHEN 'unavailable' THEN 'store-unavailable'
    WHEN 'clock_skew' THEN 'clock-skew' ELSE last_error END
WHERE last_error IN ('limit', 'memory', 'unavailable', 'clock_skew');

-- Luật đã khớp trước bản này không được thành "30 ngày không khớp" ngay sau khi nâng.
UPDATE siem.rule_state s SET last_match_at = m.at
FROM (SELECT rule_id, max(created_at) AS at
      FROM (SELECT rule_id, created_at FROM siem.alerts UNION ALL SELECT rule_id, created_at FROM siem.rule_signals) u
      GROUP BY rule_id) m
WHERE s.rule_id = m.rule_id AND s.last_match_at IS NULL;

-- +goose Down
REVOKE SELECT ON siem.rule_state, siem.rule_gaps FROM siem_api;
ALTER TABLE siem.rule_state
    DROP COLUMN IF EXISTS last_run_at,
    DROP COLUMN IF EXISTS last_match_at,
    DROP COLUMN IF EXISTS error_since,
    DROP COLUMN IF EXISTS partial_at,
    DROP COLUMN IF EXISTS matches,
    DROP COLUMN IF EXISTS empty_entities;
