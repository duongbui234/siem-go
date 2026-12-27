-- Khoá API thay token tĩnh, và thu quyền ghi của siem_app trên cảnh báo (LLD 08 mục 3.1, 4). Chỉ gói internal/auth
-- viết SQL lên siem.api_keys. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.api_keys (
    key_id       uuid        PRIMARY KEY,
    token_sha256 bytea       NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32), -- khoá chỉ hiện một lần lúc tạo
    name         text        NOT NULL CHECK (name ~ '^[a-z][a-z0-9._-]{1,63}$'),
    owner_id     uuid        NOT NULL REFERENCES siem.users,
    permissions  text[]      NOT NULL CHECK (cardinality(permissions) > 0 AND array_position(permissions, NULL) IS NULL),
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '366 days'),
    last_used_at timestamptz,
    revoked_at   timestamptz,
    UNIQUE (owner_id, name)
);
-- api đọc khoá và chỉ ghi được giờ dùng gần nhất: không tạo, không sống lại khoá đã thu hồi, không nới hạn (T-54).
GRANT SELECT ON siem.api_keys TO siem_api;
GRANT UPDATE (last_used_at) ON siem.api_keys TO siem_api;

-- siem_app hết ghi được kết luận, ghi chú và giờ đóng. Nó giữ status và acknowledged_at vì jobs đưa cảnh báo về
-- "mới" (ADR-0047); hai CHECK đang có làm nó không đóng và không mở lại được cảnh báo (T-05).
REVOKE UPDATE ON siem.alerts FROM siem_app;
GRANT UPDATE (status, acknowledged_at, event_count, first_event_time, last_event_time, source_ids, updated_at)
    ON siem.alerts TO siem_app;

-- +goose Down
GRANT UPDATE ON siem.alerts TO siem_app;
DROP TABLE IF EXISTS siem.api_keys;
