-- Trang dashboard người dùng tự tạo (ADR-0063, LLD 14 mục 3.9, ticket 58). Mỗi dòng là một trang: source là tệp YAML
-- cùng định dạng trang đi kèm; name là khoá "name" của tệp đó và summary là số ô cùng các biến của nó, tính lúc ghi để
-- liệt kê trang không phải đọc tệp (1.000 tệp 64 KiB là vài trăm MB cấp phát mỗi lần mở danh sách). owner_id NULL là trang không
-- chủ (do siemctl content import tạo), và trang không chủ thì phải chia sẻ, không thì không ai mở được nó. revision tăng
-- mỗi lần sửa nội dung, để hai người sửa cùng lúc không đè nhau. Người không bị xoá (chỉ bị khoá), nên khoá ngoại tới
-- siem.users không cản việc gì. file_id là khoá "id" trong tệp: với trang không chủ, siemctl content import dùng nó để
-- biết tệp nào cập nhật trang nào (ticket 59), nên giữa các trang không chủ nó là duy nhất. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.dashboards (
    page_key   text        PRIMARY KEY CHECK (page_key ~ '^u-[0-9a-f]{16}$'),
    owner_id   uuid        REFERENCES siem.users (user_id),
    shared     boolean     NOT NULL DEFAULT false,
    revision   integer     NOT NULL DEFAULT 1 CHECK (revision >= 1),
    file_id    text        NOT NULL CHECK (file_id ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    name       text        NOT NULL CHECK (octet_length(name) BETWEEN 1 AND 128),
    source     text        NOT NULL CHECK (octet_length(source) <= 65536),
    summary    jsonb       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (owner_id IS NOT NULL OR shared)
);
CREATE INDEX IF NOT EXISTS dashboards_owner ON siem.dashboards (owner_id);
CREATE UNIQUE INDEX IF NOT EXISTS dashboards_ownerless_file ON siem.dashboards (file_id) WHERE owner_id IS NULL;

-- api không đổi được chủ, mã trang hay giờ tạo của một trang: chỉ nội dung và việc chia sẻ.
GRANT SELECT, INSERT, DELETE ON siem.dashboards TO siem_api;
GRANT UPDATE (shared, revision, file_id, name, source, summary, updated_at) ON siem.dashboards TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.dashboards;
