-- Khoảng hở "bị cắt" của luật tức thời ghi kèm số tín hiệu đã bỏ vì trần (LLD 12 mục 3.6, INV-10). Khoảng hở khác để
-- NULL. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.rule_gaps ADD COLUMN IF NOT EXISTS dropped bigint CHECK (dropped >= 0);

-- +goose Down
ALTER TABLE siem.rule_gaps DROP COLUMN IF EXISTS dropped;
