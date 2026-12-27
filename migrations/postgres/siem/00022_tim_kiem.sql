-- Câu tìm chạy nền, kết quả và câu đã lưu (LLD 08 mục 3.2, 4). Chỉ gói internal/search viết SQL lên ba bảng này.
-- Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.searches (
    search_id        uuid        PRIMARY KEY,
    user_id          uuid        NOT NULL REFERENCES siem.users,
    key_id           uuid        REFERENCES siem.api_keys,                  -- NULL: tạo bằng phiên trình duyệt
    query            text        NOT NULL CHECK (octet_length(query) <= 8192),
    earliest         timestamptz NOT NULL,                                  -- tuyệt đối: "now" đã tính một lần lúc tạo
    latest           timestamptz NOT NULL CHECK (latest > earliest),
    state            text        NOT NULL DEFAULT 'queued'
                     CHECK (state IN ('queued', 'running', 'done', 'failed', 'canceled', 'expired')),
    cancel_requested boolean     NOT NULL DEFAULT false,
    attempts         smallint    NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 2),
    lease            uuid,                                                  -- quyền chạy; chỉ người cầm nó kết thúc được câu
    lease_until      timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    source_ids       text[]      CHECK (source_ids IS NULL OR array_position(source_ids, NULL) IS NULL), -- nguồn được đọc LÚC CHẠY; NULL: mọi nguồn
    reads_audit      boolean     NOT NULL DEFAULT false,
    rows_read        bigint      NOT NULL DEFAULT 0 CHECK (rows_read >= 0),
    rows_total       bigint      NOT NULL DEFAULT 0 CHECK (rows_total >= 0),
    path             text        NOT NULL DEFAULT '' CHECK (path IN ('', 'clickhouse', 'go')),
    partial          text[]      NOT NULL DEFAULT '{}',
    columns          text[],
    result_rows      integer     CHECK (result_rows >= 0),
    result_bytes     bigint      CHECK (result_bytes BETWEEN 0 AND 16777216),
    error_code       text        NOT NULL DEFAULT '',
    error_detail     text        NOT NULL DEFAULT '' CHECK (octet_length(error_detail) <= 2048),
    CHECK ((state = 'running') = (lease IS NOT NULL AND lease_until IS NOT NULL)),
    CHECK (state <> 'done' OR (result_rows IS NOT NULL AND result_bytes IS NOT NULL AND columns IS NOT NULL AND finished_at IS NOT NULL)),
    CHECK (state <> 'failed' OR error_code <> '')
);
CREATE INDEX IF NOT EXISTS searches_waiting_idx ON siem.searches (created_at) WHERE state IN ('queued', 'running');
CREATE INDEX IF NOT EXISTS searches_user_idx ON siem.searches (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS searches_created_idx ON siem.searches (created_at);

-- UNLOGGED: kết quả dựng lại được bằng cách chạy lại, không đáng ghi WAL. PostgreSQL sập thì bảng rỗng, và một câu đã
-- "done" không còn trang 0 được báo là "kết quả đã mất" chứ không phải 0 dòng (INV-06).
CREATE UNLOGGED TABLE IF NOT EXISTS siem.search_results (
    search_id uuid    NOT NULL REFERENCES siem.searches ON DELETE CASCADE,
    page      integer NOT NULL CHECK (page >= 0),
    rows      bytea   NOT NULL, -- JSON [["ô",…],…]; bytea vì jsonb từ chối \u0000
    PRIMARY KEY (search_id, page)
);

CREATE TABLE IF NOT EXISTS siem.saved_searches (
    saved_id   uuid        PRIMARY KEY,
    user_id    uuid        NOT NULL REFERENCES siem.users,
    name       text        NOT NULL CHECK (name <> '' AND octet_length(name) <= 128),
    query      text        NOT NULL CHECK (query <> '' AND octet_length(query) <= 8192),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, name)
);

-- Chỉ api đụng tới. siem_app không có gì: chiếm được ingest hay jobs cũng không đọc được kết quả tìm của ai.
GRANT SELECT, INSERT, UPDATE, DELETE ON siem.searches TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.search_results TO siem_api;
GRANT SELECT, INSERT, DELETE ON siem.saved_searches TO siem_api;

-- Dòng kiểm toán của một lần tìm mang nguyên câu; 8 KiB ký tự điều khiển thành khoảng 48 KiB JSON.
ALTER TABLE siem.audit_log DROP CONSTRAINT IF EXISTS audit_log_detail_check;
ALTER TABLE siem.audit_log ADD CONSTRAINT audit_log_detail_check CHECK (octet_length(detail) <= 65536);

-- +goose Down
ALTER TABLE siem.audit_log DROP CONSTRAINT IF EXISTS audit_log_detail_check;
ALTER TABLE siem.audit_log ADD CONSTRAINT audit_log_detail_check CHECK (octet_length(detail) <= 16384) NOT VALID;
DROP TABLE IF EXISTS siem.saved_searches;
DROP TABLE IF EXISTS siem.search_results;
DROP TABLE IF EXISTS siem.searches;
