-- Luật nằm trong PostgreSQL và có phiên bản (LLD 09 mục 3.1 và 4, ADR-0046). siemctl migrate up gieo luật từ tệp; api
-- sửa; jobs chỉ đọc, nên một jobs bị chiếm không đổi được thứ nó đang canh. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.rules (
    rule_id    text        PRIMARY KEY CHECK (rule_id ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    version    integer     NOT NULL CHECK (version > 0),  -- phiên bản đang chạy
    mode       text        NOT NULL CHECK (mode IN ('draft', 'record', 'alert', 'paused')),
    mode_since timestamptz NOT NULL DEFAULT now(),        -- chế độ alert chỉ kêu cho cửa sổ kết thúc sau mốc này
    resumed_at timestamptz,                               -- lần gần nhất bật lại sau nháp hay tạm dừng
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Chỉ thêm: không role nào sửa hay xoá được một phiên bản đã lưu, nên câu "vì sao" của một cảnh báo luôn tra lại được.
CREATE TABLE IF NOT EXISTS siem.rule_versions (
    rule_id    text        NOT NULL REFERENCES siem.rules,
    version    integer     NOT NULL CHECK (version > 0),
    source     text        NOT NULL CHECK (octet_length(source) BETWEEN 1 AND 65536), -- YAML nguyên văn
    author     text        NOT NULL CHECK (author <> ''),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (rule_id, version)
);

GRANT SELECT ON siem.rules, siem.rule_versions TO siem_app, siem_api;
GRANT INSERT ON siem.rules, siem.rule_versions TO siem_api;
GRANT UPDATE (version, mode, mode_since, resumed_at, updated_at) ON siem.rules TO siem_api;

-- Bản của bảng luật mà bộ chạy đã đăng ký. rule_version giữ nghĩa cũ (bản của tệp) để quay lui về bản đọc tệp thì luật
-- vẫn chạy: bản cũ bỏ qua luật có số bản đã lưu lớn hơn số trong tệp của nó.
ALTER TABLE siem.rule_state ADD COLUMN IF NOT EXISTS config_version integer;

-- +goose Down
ALTER TABLE siem.rule_state DROP COLUMN IF EXISTS config_version;
DROP TABLE IF EXISTS siem.rule_versions;
DROP TABLE IF EXISTS siem.rules;
