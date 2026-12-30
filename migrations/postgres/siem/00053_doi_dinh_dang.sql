-- Báo khi một nguồn đổi định dạng log hay lệch giờ (LLD 11e, ticket 36). Ba bảng của việc format-check: số đếm mỗi 5 phút,
-- băm của các khoá "unmapped" đã thấy, và trạng thái mỗi nguồn. Không bảng nào giữ nội dung log: khoá lạ chỉ là số băm, do
-- ClickHouse tính (T-17). Mọi lệnh chạy lại được.

-- +goose Up
-- Một dòng cho mỗi nguồn và mỗi khoảng 5 phút của ingest_time. Đếm lại một khoảng thì ghi đè, nên không cộng đôi.
CREATE TABLE IF NOT EXISTS siem.source_format_stats (
    source_id    text        NOT NULL CHECK (source_id <> ''),
    bucket       timestamptz NOT NULL,
    events       bigint      NOT NULL,
    unparsed     bigint      NOT NULL,
    expected     bigint      NOT NULL, -- dòng mà trường cốt lõi được đòi (LLD 11e mục 3.1)
    classified   bigint      NOT NULL,
    strange      bigint      NOT NULL,
    skewed       bigint      NOT NULL,
    skew_seconds bigint      NOT NULL, -- trung vị độ lệch của các dòng skewed
    core         jsonb       NOT NULL, -- {tên trường cốt lõi: số dòng có}
    suspect      boolean     NOT NULL DEFAULT false, -- đếm lúc nguồn đang đổi: không vào mốc bảy ngày
    PRIMARY KEY (source_id, bucket)
);
CREATE INDEX IF NOT EXISTS source_format_stats_bucket_idx ON siem.source_format_stats (bucket);

CREATE TABLE IF NOT EXISTS siem.source_format_keys (
    source_id  text        NOT NULL,
    key_hash   bigint      NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    PRIMARY KEY (source_id, key_hash)
);

CREATE TABLE IF NOT EXISTS siem.source_format_state (
    source_id  text        PRIMARY KEY,
    parser     text        NOT NULL,           -- dấu của parser đang được đếm (LLD 11e mục 4.3)
    learned    bigint      NOT NULL DEFAULT 0, -- số dòng đã dùng để học khoá kể từ lần đổi parser gần nhất
    thin       boolean     NOT NULL,           -- chưa đủ mẫu
    drifting   boolean     NOT NULL,
    skewed     boolean     NOT NULL,
    baseline   jsonb,                          -- mốc đóng băng lúc vào trạng thái đổi; NULL khi không đổi
    findings   jsonb       NOT NULL,           -- những gì đang sai, cho câu báo, trang Nguồn và siemctl
    entered_at timestamptz,
    checked_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON siem.source_format_stats, siem.source_format_keys, siem.source_format_state TO siem_app;
-- Trang Nguồn chỉ đọc trạng thái.
GRANT SELECT ON siem.source_format_state TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.source_format_state;
DROP TABLE IF EXISTS siem.source_format_keys;
DROP TABLE IF EXISTS siem.source_format_stats;
