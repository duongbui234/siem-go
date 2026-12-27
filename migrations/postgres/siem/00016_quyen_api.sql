-- Quyền của role siem_api, và thôi tự cấp quyền cho bảng mới (ADR-0046, LLD 07 mục 4). Mọi lệnh chạy
-- lại được.

-- +goose Up
GRANT USAGE ON SCHEMA siem TO siem_api;

-- Từ đây bảng và sequence siem_migrate tạo không tự cấp gì cho siem_app: migration tạo bảng mới phải
-- viết ra từng GRANT, nên một bảng người dùng hay nhật ký kiểm toán không lặng lẽ ghi được từ tiến
-- trình bị chiếm. Quyền đã cấp cho các bảng cũ giữ nguyên.
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM siem_app;

-- api chỉ đọc danh tính bản cài và cảnh báo, và chỉ đổi được các cột của việc nhận và đóng: nội dung
-- cảnh báo (số sự kiện, nguồn, cửa sổ) là bằng chứng, không sửa được từ REST hay web.
GRANT SELECT ON siem.install, siem.alerts TO siem_api;
GRANT UPDATE (status, verdict, note, acknowledged_at, closed_at, updated_at) ON siem.alerts TO siem_api;

-- +goose Down
REVOKE UPDATE (status, verdict, note, acknowledged_at, closed_at, updated_at) ON siem.alerts FROM siem_api;
REVOKE SELECT ON siem.install, siem.alerts FROM siem_api;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO siem_app;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA siem
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO siem_app;
REVOKE USAGE ON SCHEMA siem FROM siem_api;
