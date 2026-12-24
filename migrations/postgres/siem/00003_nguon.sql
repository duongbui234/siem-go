-- Nguồn, danh tính kết nối và số phiên bản cấu hình (LLD 03 mục 4.1, ADR-0023). Chỉ siemctl (tài
-- khoản quản trị) ghi: siem_app chỉ đọc, nên chiếm được một tiến trình cũng không tự cấp được token
-- (T-05). Mọi lệnh chạy lại được.

-- +goose Up
-- Lớp thời hạn: lớp 0 (90 ngày) luôn có; lớp khác phải khai trước khi nguồn dùng.
CREATE TABLE IF NOT EXISTS siem.storage_classes (
    class          smallint PRIMARY KEY CHECK (class BETWEEN 0 AND 7),
    retention_days integer  NOT NULL CHECK (retention_days BETWEEN 7 AND 10000)
);
INSERT INTO siem.storage_classes (class, retention_days) VALUES (0, 90) ON CONFLICT DO NOTHING;

-- source_id nằm trong event_id nên không đổi được sau khi tạo. Ba tên dành riêng cho dữ liệu do
-- chính siem-go sinh ra.
CREATE TABLE IF NOT EXISTS siem.sources (
    source_id     text        PRIMARY KEY
                  CHECK (source_id ~ '^[a-z][a-z0-9-]{1,31}$' AND source_id NOT IN ('audit', 'findings', 'smoke')),
    parser        text        NOT NULL CHECK (parser <> ''),
    timezone      text        NOT NULL DEFAULT 'UTC' CHECK (timezone <> ''),
    storage_class smallint    NOT NULL DEFAULT 0 REFERENCES siem.storage_classes,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Chỉ giữ mã băm SHA-256 của token hay chứng chỉ. Thu hồi là đặt revoked_at, không xoá dòng.
CREATE TABLE IF NOT EXISTS siem.source_identities (
    sha256     bytea       PRIMARY KEY CHECK (octet_length(sha256) = 32),
    kind       text        NOT NULL CHECK (kind IN ('token', 'cert')),
    source_id  text        NOT NULL REFERENCES siem.sources,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

-- version tăng trong cùng giao dịch với mỗi lần ghi, để tiến trình biết lúc nào phải đọc lại.
CREATE TABLE IF NOT EXISTS siem.config_versions (
    kind      text   PRIMARY KEY,
    version   bigint NOT NULL DEFAULT 0,
    confirmed bigint NOT NULL DEFAULT 0
);
INSERT INTO siem.config_versions (kind) VALUES ('sources') ON CONFLICT DO NOTHING;

REVOKE INSERT, UPDATE, DELETE
    ON siem.storage_classes, siem.sources, siem.source_identities, siem.config_versions FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.source_identities;
DROP TABLE IF EXISTS siem.sources;
DROP TABLE IF EXISTS siem.storage_classes;
DROP TABLE IF EXISTS siem.config_versions;
