-- Số dòng parser cố ý không giữ (bước drop và sample, LLD 11 mục 3.7) nằm cạnh số lô của trang nguồn. normalizer chạy
-- bằng siem_app, đã có INSERT; quyền sửa là theo cột nên hai cột mới cần cấp riêng. siem_api đọc cả bảng. Mọi lệnh chạy
-- lại được.

-- +goose Up
ALTER TABLE siem.source_stats
    ADD COLUMN IF NOT EXISTS dropped bigint NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    ADD COLUMN IF NOT EXISTS sampled bigint NOT NULL DEFAULT 0 CHECK (sampled >= 0);
GRANT UPDATE (dropped, sampled) ON siem.source_stats TO siem_app;

-- +goose Down
REVOKE UPDATE (dropped, sampled) ON siem.source_stats FROM siem_app;
ALTER TABLE siem.source_stats DROP COLUMN IF EXISTS dropped, DROP COLUMN IF EXISTS sampled;
