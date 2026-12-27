-- Múi giờ của bản cài, để in giờ cho người đọc (ADR-0048, LLD 07 mục 3.8). NULL là chưa khai, tức UTC.
-- Chỉ siemctl ghi: siem_app và siem_api chỉ có SELECT trên siem.install. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.install ADD COLUMN IF NOT EXISTS time_zone text CHECK (time_zone <> '');

-- +goose Down
ALTER TABLE siem.install DROP COLUMN IF EXISTS time_zone;
