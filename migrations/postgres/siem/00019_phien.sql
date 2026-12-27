-- Phiên đăng nhập trên trình duyệt (LLD 07 mục 3.4, 4). Chỉ gói internal/auth viết SQL lên bảng này. Mọi lệnh chạy
-- lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.sessions (
    token_sha256 bytea       PRIMARY KEY CHECK (octet_length(token_sha256) = 32), -- token chỉ nằm ở cookie
    user_id      uuid        NOT NULL REFERENCES siem.users,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),                              -- cho hạn không dùng
    expires_at   timestamptz NOT NULL,                                            -- hạn tổng, không kéo dài được
    client_ip    inet,
    user_agent   text        NOT NULL DEFAULT '' CHECK (octet_length(user_agent) <= 256)
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON siem.sessions (user_id, created_at);
-- api tạo, đọc, xoá phiên, và chỉ sửa được giờ dùng gần nhất: hạn tổng không nới được. siem_app không có gì.
GRANT SELECT, INSERT, DELETE ON siem.sessions TO siem_api;
GRANT UPDATE (last_seen_at) ON siem.sessions TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.sessions;
