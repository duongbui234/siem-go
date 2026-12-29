-- Công tắc che bí mật theo nguồn (T-39, ADR-0032, LLD 11 mục 3.6). Mặc định bật: nguồn đang có cũng được che từ lúc nâng.
-- Chạy lại được. siem_api chỉ sửa được đúng các cột nó được cấp (00032), nên cột mới cần dòng GRANT riêng.

-- +goose Up
ALTER TABLE siem.sources ADD COLUMN IF NOT EXISTS mask_secrets boolean NOT NULL DEFAULT true;
GRANT UPDATE (mask_secrets) ON siem.sources TO siem_api;

-- +goose Down
REVOKE UPDATE (mask_secrets) ON siem.sources FROM siem_api;
ALTER TABLE siem.sources DROP COLUMN IF EXISTS mask_secrets;
