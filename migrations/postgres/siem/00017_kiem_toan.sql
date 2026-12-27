-- Bảng kiểm toán chỉ thêm, móc chuỗi băm (LLD 07 mục 3.6, ADR-0046). Chỉ gói internal/audit viết SQL lên
-- bảng này. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.audit_log (
    seq        bigint      PRIMARY KEY CHECK (seq > 0),                      -- liền từ 1; do Append đếm, không dùng sequence
    at         timestamptz NOT NULL,                                         -- giờ của PostgreSQL, lấy sau khi có khoá
    actor      text        NOT NULL CHECK (actor <> ''),                     -- "truc-1", "cli:root", "token:static"
    action     text        NOT NULL CHECK (action ~ '^[a-z]+(\.[a-z_]+)+$'), -- "alert.close", "token.create"
    object     text        NOT NULL,                                         -- tên hay mã của thứ bị đụng; rỗng khi là cả bản cài
    result     text        NOT NULL CHECK (result IN ('ok', 'denied')),
    client_ip  inet,                                                         -- NULL khi là siemctl
    request_id text        NOT NULL,
    detail     text        NOT NULL CHECK (octet_length(detail) <= 16384),   -- JSON dạng chữ, đúng từng byte đã băm
    prev_hash  bytea       NOT NULL CHECK (octet_length(prev_hash) = 32),
    hash       bytea       NOT NULL CHECK (octet_length(hash) = 32)
);
-- Không ai ngoài quản trị sửa hay xoá được: api chỉ thêm và đọc, jobs chỉ đọc (để sau này chép ra ngoài).
GRANT SELECT, INSERT ON siem.audit_log TO siem_api;
GRANT SELECT ON siem.audit_log TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.audit_log;
