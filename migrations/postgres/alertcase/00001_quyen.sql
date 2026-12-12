-- Quyền của svc_alertcase trên schema alertcase (ADR-0010). Bảng thêm ở tệp sau (ticket 09);
-- default privileges làm mọi bảng siem_migrate tạo trong schema tự cấp DML cho svc_alertcase.
-- GRANT, REVOKE chạy lại không lỗi, nên tệp chạy hai lần được.

-- +goose Up
GRANT USAGE ON SCHEMA alertcase TO svc_alertcase;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA alertcase
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_alertcase;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA alertcase
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO svc_alertcase;

-- +goose Down
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA alertcase
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM svc_alertcase;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA alertcase
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM svc_alertcase;
REVOKE USAGE ON SCHEMA alertcase FROM svc_alertcase;
