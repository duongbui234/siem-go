-- Tài khoản khẩn cấp (LLD 10 mục 3.2): đường vào dự phòng khi nhà cung cấp danh tính chết. Luôn là quản trị và luôn có
-- mã hai lớp; hai điều đó do database giữ, nên đường code nào quên cũng không hạ quyền hay gỡ mã được. Mọi lệnh chạy lại
-- được.

-- +goose Up
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS emergency     boolean     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS last_login_at timestamptz;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_is_admin;
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_is_admin CHECK (NOT emergency OR role_id = 'admin');
-- Không có mã thì lần vào kế tiếp ai cầm mật khẩu cũng gắn được điện thoại của mình: đúng thứ việc đăng ký sẵn chặn.
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_has_totp;
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_has_totp CHECK (NOT emergency OR totp_secret IS NOT NULL);
GRANT UPDATE (last_login_at) ON siem.users TO siem_api;

-- jobs nhắc khi lâu không ai thử đường vào này. siem_app không đọc được bảng người (T-05), nên nó chỉ thấy khung nhìn
-- này: tên, đang khoá hay không, và lần thử gần nhất của riêng các tài khoản khẩn cấp. Không có băm, không có khoá.
CREATE OR REPLACE VIEW siem.emergency_accounts AS
    SELECT login, disabled_at IS NOT NULL AS disabled, coalesce(last_login_at, created_at) AS last_tried
    FROM siem.users WHERE emergency;
GRANT SELECT ON siem.emergency_accounts TO siem_app;

-- +goose Down
DROP VIEW IF EXISTS siem.emergency_accounts;
REVOKE UPDATE (last_login_at) ON siem.users FROM siem_api;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_has_totp;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_is_admin;
ALTER TABLE siem.users
    DROP COLUMN IF EXISTS emergency,
    DROP COLUMN IF EXISTS last_login_at;
