-- Cảnh báo "đếm thiếu" (ADR-0055, LLD 12 mục 3.7): luật tức thời chạm trần tín hiệu thì khoảng hở giữ thêm quãng giờ
-- sự kiện của phần bị bỏ, và cảnh báo của luật có quãng phủ giao với nó mang dấu. Khoảng hở khác, và khoảng hở ghi từ
-- trước, để NULL; cảnh báo có từ trước để false. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.rule_gaps
    ADD COLUMN IF NOT EXISTS event_from timestamptz,
    ADD COLUMN IF NOT EXISTS event_to   timestamptz CHECK (event_to >= event_from);
ALTER TABLE siem.alerts ADD COLUMN IF NOT EXISTS count_incomplete boolean NOT NULL DEFAULT false;
-- jobs bật được dấu; api chỉ đọc. Mã không có đường nào tắt dấu.
GRANT UPDATE (count_incomplete) ON siem.alerts TO siem_app;

-- +goose Down
ALTER TABLE siem.alerts DROP COLUMN IF EXISTS count_incomplete;
ALTER TABLE siem.rule_gaps
    DROP COLUMN IF EXISTS event_to,
    DROP COLUMN IF EXISTS event_from;
