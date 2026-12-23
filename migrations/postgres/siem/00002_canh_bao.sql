-- Cảnh báo và các lần phát của nó (LLD 06-7 mục 3, 6). Bảng vụ việc, SLA, outbox và khoá ngoại
-- alerts.case_id → cases thêm ở giai đoạn sau. Cột tenant_id còn tới ticket 13. Mọi lệnh chạy lại
-- được (LLD 06-13 mục 4.2).

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.alerts (
    tenant_id        text NOT NULL,
    alert_id         text NOT NULL CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id          text NOT NULL,
    rule_version     integer NOT NULL,
    rule_name        text NOT NULL,
    origin           text NOT NULL,
    origin_ref       text,
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    entity_key       text NOT NULL,
    window_start     timestamptz NOT NULL,
    first_event_time timestamptz NOT NULL,
    last_event_time  timestamptz NOT NULL,
    event_count      bigint NOT NULL,
    hit_count        integer NOT NULL DEFAULT 1,   -- số signal_id khác nhau trong alert_signals
    risk_score       smallint NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    mitre_tactics    text[] NOT NULL DEFAULT '{}',
    sample_event_ids text[] NOT NULL DEFAULT '{}',
    fields           jsonb NOT NULL DEFAULT '{}',
    mitre            text[] NOT NULL DEFAULT '{}',
    case_id          uuid,                         -- luôn NULL tới khi có vụ việc
    detected_at      timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id)
);
-- Đúng thứ tự của GET /v1/alerts; alert_id ở cuối để hai cảnh báo cùng created_at có thứ tự cố
-- định, nếu không lật trang có thể sót hoặc lặp dòng.
CREATE INDEX IF NOT EXISTS alerts_recent_idx ON siem.alerts (tenant_id, created_at DESC, alert_id DESC);
CREATE INDEX IF NOT EXISTS alerts_origin_ref_idx ON siem.alerts (tenant_id, origin_ref) WHERE origin_ref IS NOT NULL;

-- Mỗi lần phát của một cảnh báo; khoá chính chặn đếm hai lần bản phát lại. Khoá ngoại hoãn tới
-- lúc commit vì giao dịch chèn dòng này trước dòng alerts (LLD 06-7 mục 3 bước 2).
CREATE TABLE IF NOT EXISTS siem.alert_signals (
    tenant_id   text NOT NULL,
    alert_id    text NOT NULL,
    signal_id   bytea NOT NULL CHECK (octet_length(signal_id) = 16),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, alert_id, signal_id),
    FOREIGN KEY (tenant_id, alert_id) REFERENCES siem.alerts DEFERRABLE INITIALLY DEFERRED
);

-- +goose Down
DROP TABLE IF EXISTS siem.alert_signals;
DROP TABLE IF EXISTS siem.alerts;
