-- Ngoại lệ chặn cảnh báo, không chặn tín hiệu (ADR-0034, LLD 09 mục 3.5 và 4). api tạo và tắt; jobs chỉ đọc và đếm số
-- lần chặn, nên một jobs bị chiếm không nới được ngoại lệ để giấu một đợt tấn công (T-56). Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.exceptions (
    exception_id uuid        PRIMARY KEY,
    rule_id      text        REFERENCES siem.rules,     -- NULL: mọi luật
    condition    text        NOT NULL CHECK (octet_length(condition) BETWEEN 1 AND 4096),
    reason       text        NOT NULL CHECK (char_length(reason) BETWEEN 3 AND 500),
    author       text        NOT NULL CHECK (author <> ''),
    created_at   timestamptz NOT NULL DEFAULT now(),
    -- Hạn bắt buộc: không ngoại lệ nào sống mãi mà không ai phải nhìn lại.
    expires_at   timestamptz NOT NULL CHECK (expires_at > created_at AND expires_at <= created_at + interval '366 days'),
    disabled_at  timestamptz,
    disabled_by  text,
    hits         bigint      NOT NULL DEFAULT 0 CHECK (hits >= 0), -- số tín hiệu đã chặn
    last_hit_at  timestamptz
);

GRANT SELECT ON siem.exceptions TO siem_app, siem_api;
GRANT INSERT ON siem.exceptions TO siem_api;
GRANT UPDATE (disabled_at, disabled_by) ON siem.exceptions TO siem_api; -- tắt sớm; không role nào xoá được
GRANT UPDATE (hits, last_hit_at) ON siem.exceptions TO siem_app;

-- Ngoại lệ đang chặn tín hiệu này. NULL: không bị chặn. Đổi giữa hai trạng thái là một lý do ghi lại tín hiệu.
ALTER TABLE siem.rule_signals ADD COLUMN IF NOT EXISTS exception_id uuid;
GRANT UPDATE (exception_id) ON siem.rule_signals TO siem_app;

-- +goose Down
ALTER TABLE siem.rule_signals DROP COLUMN IF EXISTS exception_id;
DROP TABLE IF EXISTS siem.exceptions;
