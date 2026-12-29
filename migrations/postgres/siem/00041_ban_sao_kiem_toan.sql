-- Mốc của việc chép nhật ký kiểm toán ra khỏi PostgreSQL (LLD 10 mục 3.13): đã chép tới dòng nào, và băm của dòng đó. Chỉ
-- gói internal/audit viết SQL lên bảng này. Mọi lệnh chạy lại được.

-- +goose Up
-- Một dòng cho cả bản cài: only_row là khoá chính và chỉ nhận true. Giữ băm chứ không chỉ giữ số: bảng kiểm toán bị cắt
-- đuôi rồi ghi tiếp thì số thứ tự vẫn lớn dần, chỉ băm nói được là đã khác.
CREATE TABLE IF NOT EXISTS siem.audit_export (
    only_row    boolean     PRIMARY KEY DEFAULT true CHECK (only_row),
    seq         bigint      NOT NULL CHECK (seq >= 0),
    hash        bytea       NOT NULL CHECK (octet_length(hash) = 32),
    exported_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT ON siem.audit_export TO siem_app;
GRANT UPDATE (seq, hash, exported_at) ON siem.audit_export TO siem_app;
GRANT SELECT ON siem.audit_export TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.audit_export;
