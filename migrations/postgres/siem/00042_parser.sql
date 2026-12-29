-- Parser người vận hành thêm (LLD 11 mục 3.4, ADR-0032). Parser đi kèm nằm trong binary, không có ở đây. Chỉ tài
-- khoản quản trị (siemctl) ghi; ticket 09 thêm quyền ghi cho trang web cùng kết quả sáu cổng. Mọi lệnh chạy lại được.

-- +goose Up
-- name là id trong tệp và là giá trị cột parser của nguồn. revision trỏ bản đang chạy trong parser_versions.
CREATE TABLE IF NOT EXISTS siem.parsers (
    name       text        PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    revision   integer     NOT NULL CHECK (revision >= 1),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Mỗi lần sửa là một dòng mới, không bao giờ sửa tại chỗ: cột parser_version của một sự kiện cũ vẫn tra lại được tệp
-- đã sinh ra nó. version là semver khai trong tệp, revision là số lần sửa.
CREATE TABLE IF NOT EXISTS siem.parser_versions (
    name       text        NOT NULL REFERENCES siem.parsers,
    revision   integer     NOT NULL CHECK (revision >= 1),
    version    text        NOT NULL,
    source     text        NOT NULL CHECK (octet_length(source) <= 65536),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, revision)
);

INSERT INTO siem.config_versions (kind) VALUES ('parsers') ON CONFLICT DO NOTHING;

GRANT SELECT ON siem.parsers, siem.parser_versions TO siem_app, siem_api;

-- +goose Down
DELETE FROM siem.config_versions WHERE kind = 'parsers';
DROP TABLE IF EXISTS siem.parser_versions;
DROP TABLE IF EXISTS siem.parsers;
