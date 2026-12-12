-- Quyền của svc_detection trên schema detection (ADR-0010). Bảng thêm ở tệp sau (ticket 08);
-- default privileges làm mọi bảng siem_migrate tạo trong schema tự cấp DML cho svc_detection.
-- GRANT, REVOKE chạy lại không lỗi, nên tệp chạy hai lần được.

-- +goose Up
GRANT USAGE ON SCHEMA detection TO svc_detection;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA detection
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO svc_detection;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA detection
    GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO svc_detection;

-- +goose Down
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA detection
    REVOKE USAGE, SELECT, UPDATE ON SEQUENCES FROM svc_detection;
ALTER DEFAULT PRIVILEGES FOR ROLE siem_migrate IN SCHEMA detection
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM svc_detection;
REVOKE USAGE ON SCHEMA detection FROM svc_detection;
