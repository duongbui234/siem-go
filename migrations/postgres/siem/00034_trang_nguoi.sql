-- Trang quản trị người và khoá API (LLD 09 mục 3.10 và 4, ADR-0046): api tạo người, đổi vai trò, tạo và thu hồi khoá.
-- siem_app vẫn không đọc được bảng nào trong số này (T-05). Mọi lệnh chạy lại được.

-- +goose Up
-- Mật khẩu đầu tiên do người khác đặt: phải đổi ở lần đăng nhập tới, và hết dùng được sau password_expires_at.
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS must_change_password boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS password_expires_at  timestamptz;
GRANT INSERT ON siem.users, siem.roles TO siem_api;
GRANT UPDATE (role_id, disabled_at, must_change_password, password_expires_at) ON siem.users TO siem_api;
GRANT UPDATE (permissions, source_ids) ON siem.roles TO siem_api;
GRANT INSERT ON siem.api_keys TO siem_api;
GRANT UPDATE (revoked_at) ON siem.api_keys TO siem_api;

-- Thu hồi khoá là một chiều, cùng cách với token nguồn (00032): api ghi được cột này, nên database chặn việc khôi phục.
DROP TRIGGER IF EXISTS api_keys_revoke_once ON siem.api_keys;
CREATE TRIGGER api_keys_revoke_once BEFORE UPDATE OF revoked_at ON siem.api_keys
    FOR EACH ROW WHEN (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at)
    EXECUTE FUNCTION siem.refuse_unrevoke();

-- +goose Down
DROP TRIGGER IF EXISTS api_keys_revoke_once ON siem.api_keys;
REVOKE UPDATE (revoked_at) ON siem.api_keys FROM siem_api;
REVOKE INSERT ON siem.api_keys FROM siem_api;
REVOKE UPDATE (permissions, source_ids) ON siem.roles FROM siem_api;
REVOKE UPDATE (role_id, disabled_at, must_change_password, password_expires_at) ON siem.users FROM siem_api;
REVOKE INSERT ON siem.users, siem.roles FROM siem_api;
ALTER TABLE siem.users DROP COLUMN IF EXISTS must_change_password, DROP COLUMN IF EXISTS password_expires_at;
