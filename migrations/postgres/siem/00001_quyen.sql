-- Quyền của siem_app trên schema siem, và bảng danh tính bản cài (ADR-0016, LLD 02 mục 3.3, 4.2).
-- default privileges làm mọi bảng siem_migrate tạo trong schema tự cấp DML cho siem_app; bảng nào
-- ứng dụng chỉ được đọc thì REVOKE ngay dưới. Mọi lệnh chạy lại được.

-- +goose Up
GRANT USAGE ON SCHEMA siem TO siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO siem_app;

-- Một dòng duy nhất: khoá chính là hằng true. profile chỉ ghi ở lần cài đầu; đổi kiểu cài là việc
-- phải làm có ý thức, không phải sửa một dòng cấu hình.
CREATE TABLE IF NOT EXISTS siem.install (
    only_row   boolean     PRIMARY KEY DEFAULT true CHECK (only_row),
    install_id uuid        NOT NULL,
    profile    text        NOT NULL CHECK (profile IN ('single', 'lab', 'cluster')),
    created_at timestamptz NOT NULL DEFAULT now()
);
-- Chỉ siemctl (tài khoản quản trị) ghi: ứng dụng bị chiếm cũng không đổi được mã hay kiểu cài.
REVOKE INSERT, UPDATE, DELETE ON siem.install FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.install;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM siem_app;
REVOKE USAGE ON SCHEMA siem FROM siem_app;
