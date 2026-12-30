-- Bảng tra (LLD 12 mục 3.10, ticket 29). Một bản là một dòng chứa cả bảng đã nén; nạp lại là thêm dòng, không sửa dòng
-- cũ. Bảng đi kèm binary không có dòng nào ở đây cho tới khi được nạp. Chỉ tài khoản quản trị (siemctl) ghi; tiến trình
-- đang chạy chỉ đọc. Mọi lệnh chạy lại được.

-- +goose Up
-- version trỏ bản đang chạy trong lookup_versions; NULL chỉ trong lúc giao dịch tạo bảng chưa xong.
CREATE TABLE IF NOT EXISTS siem.lookups (
    name       text        PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    kind       text        NOT NULL CHECK (kind IN ('ip', 'domain', 'hash', 'text')),
    version    bigint      CHECK (version >= 1),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- state: hôm nay bản nào cũng là "ready"; "loading" và "rejected" cho bước đưa xuống ClickHouse (ticket 31) và danh
-- sách tải (ticket 32). sha256 băm bản chưa nén. Trần của body là trần một bản chưa nén cộng phần gzip phình thêm.
CREATE TABLE IF NOT EXISTS siem.lookup_versions (
    name          text        NOT NULL REFERENCES siem.lookups,
    version       bigint      NOT NULL CHECK (version >= 1),
    state         text        NOT NULL CHECK (state IN ('loading', 'ready', 'rejected')),
    rows          integer     NOT NULL CHECK (rows BETWEEN 0 AND 1000000),
    columns       text[]      NOT NULL CHECK (cardinality(columns) BETWEEN 1 AND 20),
    sha256        bytea       NOT NULL CHECK (octet_length(sha256) = 32),
    body          bytea       NOT NULL CHECK (octet_length(body) <= 68157440),
    reject_reason text,
    created_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

INSERT INTO siem.config_versions (kind) VALUES ('lookups') ON CONFLICT DO NOTHING;

GRANT SELECT ON siem.lookups, siem.lookup_versions TO siem_app, siem_api;

-- +goose Down
DELETE FROM siem.config_versions WHERE kind = 'lookups';
DROP TABLE IF EXISTS siem.lookup_versions;
DROP TABLE IF EXISTS siem.lookups;
