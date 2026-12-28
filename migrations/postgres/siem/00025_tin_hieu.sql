-- Tín hiệu đã ghi ra kho sự kiện (LLD 09 mục 3.4 và 4, ADR-0036 mục 5). jobs đọc nó để biết có cần ghi lại: chưa ghi,
-- hay số đếm đã gấp đôi. Sự kiện thì nằm ở kho; bảng này chỉ là trí nhớ, giữ 8 ngày. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.rule_signals (
    signal_id    bytea       PRIMARY KEY CHECK (octet_length(signal_id) = 16),
    rule_id      text        NOT NULL,
    window_end   timestamptz NOT NULL,
    written      bigint      NOT NULL CHECK (written > 0),              -- số đếm của lần ghi gần nhất
    revision     integer     NOT NULL DEFAULT 1 CHECK (revision > 0),   -- số lần đã ghi
    exception_id uuid,                                                  -- ngoại lệ đang chặn (ticket 31)
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rule_signals_age_idx ON siem.rule_signals (window_end);

GRANT SELECT, INSERT, DELETE ON siem.rule_signals TO siem_app;
GRANT UPDATE (written, revision, exception_id) ON siem.rule_signals TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.rule_signals;
