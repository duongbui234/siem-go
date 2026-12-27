-- Chỗ bản lưu đang lệch, và chỗ nào người quản trị đã xem (ADR-0045, LLD 05 mục 3.12). Chỉ gói internal/archive viết SQL lên bảng
-- này. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.archive_findings (
    file_key   text        NOT NULL,                                        -- tên tệp, hay tên bản kê
    kind       text        NOT NULL CHECK (kind IN ('missing', 'tampered')),
    version_id text        NOT NULL,                                        -- phiên bản hay dấu xoá mới nhất đang che bản gốc; rỗng khi missing
    why        text        NOT NULL,                                        -- lệch thế nào, cho người đọc
    found_at   timestamptz NOT NULL DEFAULT now(),
    acked_at   timestamptz,                                                 -- người quản trị xác nhận lúc này; NULL là chưa
    -- Đè lần nữa lên một tệp đã xác nhận thì có version_id mới, nên là một dòng mới và chưa ai xem.
    PRIMARY KEY (file_key, kind, version_id)
);
-- jobs ghi và xoá được chỗ lệch nhưng không tự nói "đã xem" được (T-46). Quyền xoá không giấu được gì: dòng đã xác nhận bị xoá thì lượt
-- soát kế ghi lại nó là chưa ai xem.
REVOKE INSERT, UPDATE ON siem.archive_findings FROM siem_app;
GRANT INSERT (file_key, kind, version_id, why) ON siem.archive_findings TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.archive_findings;
