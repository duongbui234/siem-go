-- Mã hai lớp (LLD 10 mục 3.1 và 4): khoá TOTP của người, lúc phiên qua lớp thứ hai, mã khôi phục và bước đăng nhập đang
-- chờ mã. Bước chờ là bảng riêng chứ không phải phiên có cờ, nên không câu tra phiên nào biến nó thành phiên được.
-- Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.users
    ADD COLUMN IF NOT EXISTS totp_secret    bytea,  -- niêm bằng khoá bản cài; NULL là chưa đăng ký
    ADD COLUMN IF NOT EXISTS totp_last_step bigint; -- bước 30 giây đã dùng gần nhất: mỗi mã chỉ dùng một lần
ALTER TABLE siem.sessions ADD COLUMN IF NOT EXISTS mfa_at timestamptz; -- lúc qua lớp thứ hai; NULL là chưa qua

CREATE TABLE IF NOT EXISTS siem.recovery_codes (
    user_id     uuid        NOT NULL REFERENCES siem.users,
    code_sha256 bytea       NOT NULL CHECK (octet_length(code_sha256) = 32),
    used_at     timestamptz,
    PRIMARY KEY (user_id, code_sha256)
);

CREATE TABLE IF NOT EXISTS siem.login_steps (
    token_sha256 bytea       PRIMARY KEY CHECK (octet_length(token_sha256) = 32),
    user_id      uuid        NOT NULL REFERENCES siem.users,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    next_path    text        NOT NULL DEFAULT '' CHECK (octet_length(next_path) <= 2048)
);
CREATE INDEX IF NOT EXISTS login_steps_user_idx ON siem.login_steps (user_id, created_at);

-- Cả ba là việc của api: nó đăng ký, kiểm và gỡ mã. siem_app không có gì (T-05).
GRANT UPDATE (totp_secret, totp_last_step) ON siem.users TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.recovery_codes, siem.login_steps TO siem_api;
GRANT UPDATE (used_at) ON siem.recovery_codes TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.login_steps;
DROP TABLE IF EXISTS siem.recovery_codes;
ALTER TABLE siem.sessions DROP COLUMN IF EXISTS mfa_at;
ALTER TABLE siem.users DROP COLUMN IF EXISTS totp_secret, DROP COLUMN IF EXISTS totp_last_step;
