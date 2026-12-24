-- Bảng cảnh báo mới của giai đoạn 1 (LLD 04 mục 4) và hai bảng của bộ chạy luật. Thay hẳn
-- siem.alerts và siem.alert_signals của 00002: trước giai đoạn 1 chưa bên nào ghi cảnh báo, nên
-- không có gì để chuyển. Bảng cũ có dòng nào thì migration từ chối chạy thay vì xoá mất.

-- +goose Up
-- +goose StatementBegin
DO $$ BEGIN
    IF to_regclass('siem.alerts') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM siem.alerts) THEN
            RAISE EXCEPTION 'siem.alerts holds rows; this migration replaces the table and would drop them';
        END IF;
    END IF;
END $$;
-- +goose StatementEnd
DROP TABLE IF EXISTS siem.alert_signals;
DROP TABLE IF EXISTS siem.alerts;

-- Khoá là mã cảnh báo (ids.NewAlertID): băm mã bản cài, luật, thực thể và đầu cửa sổ, nên chạy lại
-- cùng cửa sổ trúng đúng dòng đã có (INV-05).
CREATE TABLE siem.alerts (
    alert_id         text PRIMARY KEY CHECK (alert_id ~ '^[0-9a-f]{64}$'),
    rule_id          text NOT NULL,
    rule_version     integer NOT NULL,
    rule_name        text NOT NULL,
    severity         smallint NOT NULL CHECK (severity BETWEEN 1 AND 5),
    rule_query       text NOT NULL,
    entity_fields    text[] NOT NULL CHECK (cardinality(entity_fields) BETWEEN 1 AND 2),
    entity_values    text[] NOT NULL CHECK (cardinality(entity_values) = cardinality(entity_fields)),
    entity_truncated boolean NOT NULL DEFAULT false,
    window_start     timestamptz NOT NULL,
    window_end       timestamptz NOT NULL CHECK (window_end > window_start),
    event_count      bigint NOT NULL CHECK (event_count > 0),
    first_event_time timestamptz NOT NULL,
    last_event_time  timestamptz NOT NULL,
    source_ids       text[] NOT NULL CHECK (cardinality(source_ids) > 0),
    status           text NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'acknowledged', 'closed')),
    verdict          text CHECK (verdict IN ('true_positive', 'false_positive', 'benign')),
    note             text NOT NULL DEFAULT '',
    acknowledged_at  timestamptz,
    closed_at        timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK ((status = 'closed') = (verdict IS NOT NULL)),
    CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
-- Đúng thứ tự của GET /v1/alerts, có và không lọc theo trạng thái; alert_id ở cuối để hai cảnh báo
-- cùng created_at có thứ tự cố định, nếu không lật trang có thể sót hoặc lặp dòng.
CREATE INDEX alerts_recent_idx ON siem.alerts (created_at DESC, alert_id DESC);
CREATE INDEX alerts_status_idx ON siem.alerts (status, created_at DESC, alert_id DESC);

-- Mốc, quyền chạy và lỗi của từng luật (LLD 04 mục 3.8, ADR-0027, ADR-0041).
CREATE TABLE IF NOT EXISTS siem.rule_state (
    rule_id       text PRIMARY KEY,
    rule_version  integer NOT NULL,
    covered_until timestamptz NOT NULL,
    next_run_at   timestamptz NOT NULL DEFAULT now(),
    lease_owner   text,
    lease_until   timestamptz,
    lease_epoch   bigint NOT NULL DEFAULT 0,
    started_at    timestamptz,
    crashes       smallint NOT NULL DEFAULT 0,
    timeouts      smallint NOT NULL DEFAULT 0,
    disabled_at   timestamptz,
    last_ok_at    timestamptz,
    last_error    text
);

-- Khoảng thời gian một luật đã không xét: không im lặng bỏ qua (ADR-0027).
CREATE TABLE IF NOT EXISTS siem.rule_gaps (
    rule_id    text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('ingest_range', 'event_window')),
    from_time  timestamptz NOT NULL,
    to_time    timestamptz NOT NULL CHECK (to_time > from_time),
    reason     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, kind, from_time, reason)
);

-- Tiến trình không xoá được cảnh báo, mốc hay khoảng hở: bị chiếm cũng không xoá được dấu vết.
REVOKE DELETE ON siem.alerts, siem.rule_state, siem.rule_gaps FROM siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.rule_gaps;
DROP TABLE IF EXISTS siem.rule_state;
DROP TABLE IF EXISTS siem.alerts;
