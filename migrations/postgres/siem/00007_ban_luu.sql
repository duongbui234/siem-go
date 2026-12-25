-- Tệp nào của bản lưu đã nằm trọn ở kho đối tượng (LLD 05 mục 3.11, 4.1). Mỗi dòng là một dải offset; các dải của một
-- partition nối nhau, không chồng. Chỉ gói internal/archive viết SQL lên bảng này. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.archive_files (
    topic_id      uuid        NOT NULL,
    partition     integer     NOT NULL CHECK (partition >= 0),
    from_offset   bigint      NOT NULL CHECK (from_offset >= 0),
    to_offset     bigint      NOT NULL CHECK (to_offset > from_offset),
    key           text        NOT NULL UNIQUE,
    version_id    text        NOT NULL,        -- phiên bản đã băm; ai đè hay ẩn tệp thì phiên bản này vẫn còn
    row_count     bigint      NOT NULL CHECK (row_count >= 0),
    bytes         bigint      NOT NULL CHECK (bytes > 0),
    sha256_plain  bytea       NOT NULL CHECK (octet_length(sha256_plain) = 32),  -- của Parquet, trước khi mã hoá
    sha256_stored bytea       NOT NULL CHECK (octet_length(sha256_stored) = 32), -- của tệp nằm trên kho
    min_time      timestamptz,                 -- NULL khi cả dải là phần thiếu có lý do
    max_time      timestamptz,
    uploaded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (topic_id, partition, from_offset)
);
-- jobs chỉ thêm được. Sửa hay xoá được thì ai chiếm nó đổi được băm đã ghi cho khớp với tệp mình vừa đè (T-34).
REVOKE UPDATE, DELETE ON siem.archive_files FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.archive_files;
