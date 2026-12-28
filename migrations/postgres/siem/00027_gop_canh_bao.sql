-- Thời gian nguội (ADR-0034, ADR-0036 mục 2, LLD 09 mục 3.6 và 4): cảnh báo giữ hash của thực thể, mốc hết nguội chốt
-- lúc tạo, và số cửa sổ khác đã nhập vào. Dòng tạo trước đợt này để trống hai cột đầu và chỉ nhận cửa sổ giao nhau, nên
-- nâng cấp không sinh cảnh báo thứ hai. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS entity_hash    bytea CHECK (octet_length(entity_hash) = 32),
    ADD COLUMN IF NOT EXISTS quiet_until    timestamptz,
    ADD COLUMN IF NOT EXISTS merged_windows integer NOT NULL DEFAULT 0 CHECK (merged_windows >= 0);
CREATE INDEX IF NOT EXISTS alerts_entity_idx ON siem.alerts (rule_id, entity_hash, window_start);
CREATE INDEX IF NOT EXISTS alerts_legacy_entity_idx ON siem.alerts (rule_id, window_start) WHERE entity_hash IS NULL;
-- jobs đặt entity_hash và quiet_until lúc chèn (quyền INSERT sẵn có) và không sửa được chúng sau đó: một jobs bị chiếm
-- không kéo dài được thời gian nguội của một cảnh báo để nuốt đợt tấn công sau (T-56).
GRANT UPDATE (merged_windows) ON siem.alerts TO siem_app;

-- +goose Down
DROP INDEX IF EXISTS siem.alerts_legacy_entity_idx;
DROP INDEX IF EXISTS siem.alerts_entity_idx;
ALTER TABLE siem.alerts
    DROP COLUMN IF EXISTS merged_windows,
    DROP COLUMN IF EXISTS quiet_until,
    DROP COLUMN IF EXISTS entity_hash;
