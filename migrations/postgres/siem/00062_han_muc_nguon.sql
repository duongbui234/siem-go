-- Hạn mức theo nguồn (ADR-0068, LLD 15b mục 3.7, 3.9 và 4). Mọi lệnh chạy lại được; chỉ thêm, nên bản trước của siem-go
-- chạy được trên lược đồ này (ADR-0069).
--
-- max_bytes_per_second: byte mỗi giây sau giải nén. Nguồn đã khai từ trước cũng nhận 2 MB mỗi giây. Dưới 100.000 thì một lô
-- 4 MiB mất hơn nửa phút mới trả hết nợ, và người khai gần như chắc gõ nhầm đơn vị.
-- syslog_recycle: có đóng êm kết nối syslog của nguồn khi tới tuổi không (LLD 15c).
-- quota_hits: số lần chạm hạn mức theo phút; ingest đếm, app ghi, việc quota-check và trang nguồn đọc. Giữ 24 giờ, xoá ở
-- chính lần ghi. Không có khoá ngoại tới siem.sources, như siem.source_stats: khôi phục một bản sao lưu cũ làm mất một
-- nguồn thì cả lượt ghi số đếm sẽ hỏng mãi.

-- +goose Up
ALTER TABLE siem.sources
    ADD COLUMN IF NOT EXISTS max_bytes_per_second bigint  NOT NULL DEFAULT 2000000
        CONSTRAINT sources_max_bytes_per_second_check CHECK (max_bytes_per_second BETWEEN 100000 AND 1000000000),
    ADD COLUMN IF NOT EXISTS syslog_recycle       boolean NOT NULL DEFAULT true;
GRANT UPDATE (max_bytes_per_second, syslog_recycle) ON siem.sources TO siem_api;

CREATE TABLE IF NOT EXISTS siem.quota_hits (
    instance  text        NOT NULL CHECK (octet_length(instance) BETWEEN 1 AND 255),
    source_id text        NOT NULL,
    door      text        NOT NULL CHECK (door IN ('http', 'syslog', 'udp')),
    minute    timestamptz NOT NULL,
    hits      bigint      NOT NULL CHECK (hits >= 0),
    dropped   bigint      NOT NULL DEFAULT 0 CHECK (dropped >= 0),
    PRIMARY KEY (source_id, minute, door, instance)
);
CREATE INDEX IF NOT EXISTS quota_hits_minute ON siem.quota_hits (minute);
GRANT SELECT, INSERT, DELETE ON siem.quota_hits TO siem_app;
GRANT UPDATE (hits, dropped) ON siem.quota_hits TO siem_app;
GRANT SELECT ON siem.quota_hits TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.quota_hits;
ALTER TABLE siem.sources
    DROP COLUMN IF EXISTS max_bytes_per_second,
    DROP COLUMN IF EXISTS syslog_recycle;
