-- Người và vai trò (LLD 07 mục 3.3, 3.5, 4). Chỉ gói internal/auth viết SQL lên hai bảng này. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.roles (
    role_id     text    PRIMARY KEY CHECK (role_id ~ '^[a-z][a-z0-9-]{1,31}$'),
    permissions text[]  NOT NULL,                                 -- rỗng khi builtin: quyền nằm trong mã Go
    source_ids  text[]  CHECK (source_ids IS NULL OR array_position(source_ids, NULL) IS NULL), -- NULL: mọi nguồn
    builtin     boolean NOT NULL DEFAULT false
);
INSERT INTO siem.roles (role_id, permissions, builtin)
VALUES ('admin', '{}', true), ('analyst', '{}', true), ('viewer', '{}', true) ON CONFLICT DO NOTHING;

-- Không xoá người: kiểm toán trỏ tới tên. Nghỉ việc thì đặt disabled_at.
CREATE TABLE IF NOT EXISTS siem.users (
    user_id       uuid        PRIMARY KEY,
    login         text        NOT NULL UNIQUE CHECK (login ~ '^[a-z][a-z0-9._-]{1,63}$' AND login <> 'unknown'),
    role_id       text        NOT NULL REFERENCES siem.roles,
    password_hash text,                                           -- NULL dành cho người chỉ vào bằng OIDC (đợt 4)
    failed_logins integer     NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    retry_at      timestamptz,
    disabled_at   timestamptz,
    created_at    timestamptz NOT NULL DEFAULT now()
);
-- api đọc để đăng nhập, và chỉ ghi được ba cột của lần đăng nhập và đổi mật khẩu. Tạo người và đổi vai trò là việc
-- của tài khoản quản trị (siemctl). siem_app không có gì: chiếm được ingest hay jobs cũng không đọc được băm (T-05).
GRANT SELECT ON siem.roles, siem.users TO siem_api;
GRANT UPDATE (password_hash, failed_logins, retry_at) ON siem.users TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.users;
DROP TABLE IF EXISTS siem.roles;
