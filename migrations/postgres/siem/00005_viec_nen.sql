-- Trạng thái của các việc nền trong jobs, và giờ đổi hạn giữ log (LLD 05 mục 3.2, 3.13, 4.1).
-- Mọi lệnh chạy lại được.

-- +goose Up
-- Một dòng một việc: quyền chạy có hạn, lịch, và kết quả lần cuối. Chỉ gói internal/lease viết SQL lên
-- bảng này.
CREATE TABLE IF NOT EXISTS siem.job_state (
    job           text PRIMARY KEY CHECK (job ~ '^[a-z][a-z-]{1,31}$'),
    period        interval    NOT NULL CHECK (period > interval '0'),
    next_run_at   timestamptz NOT NULL DEFAULT now(),
    lease_owner   text,
    lease_until   timestamptz,
    lease_epoch   bigint      NOT NULL DEFAULT 0,
    started_at    timestamptz,                 -- khác NULL mà quyền đã hết hạn: lần trước sập
    crashes       smallint    NOT NULL DEFAULT 0,
    last_ok_at    timestamptz,
    last_error    text,                        -- chỉ loại lỗi, không bao giờ thông điệp (T-17)
    request       jsonb,                       -- siemctl đặt, lần chạy tốt kế tiếp đọc rồi xoá
    detail        jsonb       NOT NULL DEFAULT '{}',
    registered_at timestamptz NOT NULL DEFAULT now()   -- "chưa chạy lần nào" tính từ đây
);
-- Tiến trình không xoá được một việc: bị chiếm cũng không làm mất dấu là việc đó đã thôi chạy.
REVOKE DELETE ON siem.job_state FROM siem_app;

-- Giờ đổi hạn lần cuối: log nhận trước đó giữ hạn cũ một cách hợp lệ, nên việc retention-check phải
-- biết từ lúc nào thì hạn mới có hiệu lực.
ALTER TABLE siem.storage_classes ADD COLUMN IF NOT EXISTS changed_at timestamptz NOT NULL DEFAULT now();

-- +goose Down
ALTER TABLE siem.storage_classes DROP COLUMN IF EXISTS changed_at;
DROP TABLE IF EXISTS siem.job_state;
