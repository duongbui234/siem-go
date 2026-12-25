-- Kênh gửi và hộp thư chờ gửi (LLD 06 mục 3.7, 4). Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.notify_channels (
    id            uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    name          text        NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{0,31}$'),
    kind          text        NOT NULL CHECK (kind IN ('email', 'webhook', 'slack', 'telegram')),
    target        text        NOT NULL CHECK (target <> ''), -- gửi tới đâu, qua máy nào; không bao giờ có bí mật
    secret_sealed bytea,                                     -- mở được bằng khoá bản cài, và chỉ khi target còn nguyên
    min_severity  smallint    NOT NULL DEFAULT 1 CHECK (min_severity BETWEEN 1 AND 5),
    urgent_only   boolean     NOT NULL DEFAULT false,
    enabled       boolean     NOT NULL DEFAULT true,
    failures      integer     NOT NULL DEFAULT 0, -- liên tiếp
    retry_at      timestamptz,                    -- chưa tới lúc này thì kênh không được thử; NULL là thử được
    last_ok_at    timestamptz,
    last_error    text,                           -- chỉ loại lỗi (T-17)
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS siem.outbox (
    id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(), -- mã gửi: gửi lại vẫn là mã này
    channel_id      uuid        NOT NULL REFERENCES siem.notify_channels ON DELETE CASCADE,
    kind            text        NOT NULL CHECK (kind IN ('alert', 'issue', 'test')),
    ref_id          text        NOT NULL,         -- mã cảnh báo; hoặc '<mã sự cố>:open|urgent|remind'
    payload         jsonb       NOT NULL,         -- không bao giờ có nội dung log (G2-8)
    attempts        integer     NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    dropped_at      timestamptz,                  -- chỉ người vận hành, bằng `notify drop`
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (channel_id, kind, ref_id)
);
CREATE INDEX IF NOT EXISTS outbox_due_idx ON siem.outbox (channel_id, next_attempt_at) WHERE sent_at IS NULL AND dropped_at IS NULL;

-- Chiếm được jobs thì không giấu được một tin: không xoá, không bỏ, không sửa nội dung, không đổi đích. Và không thêm được kênh để gửi dữ liệu ra ngoài.
REVOKE INSERT, UPDATE, DELETE ON siem.notify_channels FROM siem_app;
GRANT UPDATE (failures, retry_at, last_ok_at, last_error) ON siem.notify_channels TO siem_app;
REVOKE UPDATE, DELETE ON siem.outbox FROM siem_app;
GRANT UPDATE (attempts, next_attempt_at, sent_at) ON siem.outbox TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.outbox;
DROP TABLE IF EXISTS siem.notify_channels;
