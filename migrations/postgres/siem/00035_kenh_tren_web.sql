-- Kênh thông báo trên trang quản trị (LLD 09 mục 3.10 và 4): thêm loại teams, lỗi ghi theo từng tin, và phần quyền của
-- api. siem_api ghi được bí mật của kênh nhưng KHÔNG đọc lại được: nó cầm khoá của bản cài, nên đọc được cột đó là mở
-- được mọi mật khẩu hộp thư và token. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.notify_channels DROP CONSTRAINT IF EXISTS notify_channels_kind_check;
ALTER TABLE siem.notify_channels ADD CONSTRAINT notify_channels_kind_check
    CHECK (kind IN ('email', 'webhook', 'slack', 'telegram', 'teams'));

-- Vì sao lần gửi gần nhất của CHÍNH tin này hỏng: chỉ loại lỗi (T-17). NULL là chưa hỏng lần nào, hay đã gửi được.
ALTER TABLE siem.outbox ADD COLUMN IF NOT EXISTS last_error text;
-- Trang xem tin mới nhất trước, và lệnh dọn tìm tin cũ.
CREATE INDEX IF NOT EXISTS outbox_created_idx ON siem.outbox (created_at DESC);
GRANT UPDATE (last_error) ON siem.outbox TO siem_app;

GRANT SELECT (id, name, kind, target, min_severity, urgent_only, enabled, failures, retry_at, last_ok_at, last_error, created_at)
    ON siem.notify_channels TO siem_api;
GRANT INSERT ON siem.notify_channels, siem.outbox TO siem_api;
GRANT UPDATE (target, secret_sealed, min_severity, urgent_only, enabled, failures, retry_at) ON siem.notify_channels TO siem_api;
GRANT SELECT ON siem.outbox TO siem_api;
-- Gửi thử (bỏ tin thử không tới nơi) và tắt kênh (giao tin còn nợ cho kênh khác) đụng hai cột này.
GRANT UPDATE (dropped_at, next_attempt_at) ON siem.outbox TO siem_api;

-- +goose Down
REVOKE ALL ON siem.outbox FROM siem_api;
REVOKE ALL ON siem.notify_channels FROM siem_api;
REVOKE UPDATE (last_error) ON siem.outbox FROM siem_app;
DROP INDEX IF EXISTS siem.outbox_created_idx;
ALTER TABLE siem.outbox DROP COLUMN IF EXISTS last_error;
ALTER TABLE siem.notify_channels DROP CONSTRAINT IF EXISTS notify_channels_kind_check;
ALTER TABLE siem.notify_channels ADD CONSTRAINT notify_channels_kind_check
    CHECK (kind IN ('email', 'webhook', 'slack', 'telegram'));
