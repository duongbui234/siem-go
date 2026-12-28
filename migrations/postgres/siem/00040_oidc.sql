-- Đăng nhập qua một nhà cung cấp OIDC (LLD 10 mục 3.5 tới 3.7, ADR-0009). Người được nhận theo cặp (iss, sub), không
-- theo tên hay email; chỉ gói internal/auth viết SQL lên các cột và bảng này. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS oidc_issuer  text,
    ADD COLUMN IF NOT EXISTS oidc_subject text;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_oidc_pair;
ALTER TABLE siem.users ADD CONSTRAINT users_oidc_pair CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL));
-- Tài khoản khẩn cấp là đường vào khi nhà cung cấp chết hay bị chiếm: nối nó vào nhà cung cấp là buộc hai đường vào
-- chết cùng nhau. Database giữ điều này, nên đường code nào quên cũng không nối được.
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_no_oidc;
ALTER TABLE siem.users ADD CONSTRAINT users_emergency_no_oidc CHECK (NOT emergency OR oidc_subject IS NULL);
-- Một danh tính ở nhà cung cấp chỉ là một người. Người không nối có cả hai cột NULL, và NULL không trùng nhau.
CREATE UNIQUE INDEX IF NOT EXISTS users_oidc_idx ON siem.users (oidc_issuer, oidc_subject);
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS oidc_refresh_token bytea,       -- niêm bằng khoá bản cài
    ADD COLUMN IF NOT EXISTS oidc_refresh_at    timestamptz; -- lúc phải hỏi lại; NULL là không hỏi
GRANT UPDATE (oidc_refresh_token, oidc_refresh_at) ON siem.users TO siem_api;

-- Bước chờ mã của một lượt đăng nhập OIDC: oidc nói bước đó do nhà cung cấp mở, không phải do mật khẩu; refresh_token
-- giữ token làm mới (đã niêm) tới khi qua mã, vì trước đó chưa có phiên nào.
ALTER TABLE siem.login_steps
    ADD COLUMN IF NOT EXISTS oidc          boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS refresh_token bytea;

-- Một lượt đăng nhập đang chờ nhà cung cấp trả về. state chỉ giữ băm, dùng một lần; browser_sha256 gắn lượt với đúng
-- trình duyệt đã bắt đầu nó, nên link quay về của người khác không đăng nhập được cho ai (CSRF đăng nhập).
CREATE TABLE IF NOT EXISTS siem.oidc_flows (
    state_sha256   bytea       PRIMARY KEY CHECK (octet_length(state_sha256) = 32),
    browser_sha256 bytea       NOT NULL CHECK (octet_length(browser_sha256) = 32),
    nonce          text        NOT NULL,
    verifier       text        NOT NULL,
    next_path      text        NOT NULL DEFAULT '' CHECK (octet_length(next_path) <= 2048),
    expires_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS oidc_flows_expires_idx ON siem.oidc_flows (expires_at);
GRANT SELECT, INSERT, DELETE ON siem.oidc_flows TO siem_api;

-- jobs nhắc khi khoá API của một người nối OIDC sắp ngừng vì lâu không thấy người đó (LLD 10 mục 3.7). siem_app không
-- đọc được bảng người và bảng khoá (T-05), nên nó chỉ thấy tên và lần vào gần nhất của những người đang có khoá còn sống.
CREATE OR REPLACE VIEW siem.oidc_key_owners AS
    SELECT u.login, coalesce(u.last_login_at, u.created_at) AS last_seen
    FROM siem.users u
    WHERE u.oidc_subject IS NOT NULL AND u.disabled_at IS NULL AND EXISTS (
        SELECT 1 FROM siem.api_keys k WHERE k.owner_id = u.user_id AND k.revoked_at IS NULL AND k.expires_at > now());
GRANT SELECT ON siem.oidc_key_owners TO siem_app;
GRANT SELECT ON siem.emergency_accounts TO siem_api; -- api nhắc lúc khởi động khi bật OIDC mà chưa có tài khoản khẩn cấp

-- +goose Down
REVOKE SELECT ON siem.emergency_accounts FROM siem_api;
DROP VIEW IF EXISTS siem.oidc_key_owners;
DROP TABLE IF EXISTS siem.oidc_flows;
ALTER TABLE siem.login_steps
    DROP COLUMN IF EXISTS oidc,
    DROP COLUMN IF EXISTS refresh_token;
REVOKE UPDATE (oidc_refresh_token, oidc_refresh_at) ON siem.users FROM siem_api;
DROP INDEX IF EXISTS siem.users_oidc_idx;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_emergency_no_oidc;
ALTER TABLE siem.users DROP CONSTRAINT IF EXISTS users_oidc_pair;
ALTER TABLE siem.users
    DROP COLUMN IF EXISTS oidc_issuer,
    DROP COLUMN IF EXISTS oidc_subject,
    DROP COLUMN IF EXISTS oidc_refresh_token,
    DROP COLUMN IF EXISTS oidc_refresh_at;
