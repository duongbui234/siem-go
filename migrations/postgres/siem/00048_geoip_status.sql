-- Tình trạng tệp GeoIP mà mỗi normalizer đang dùng (LLD 11d mục 6.3). normalizer ghi mỗi phút, việc geoip của jobs đọc
-- để mở sự cố; cả hai là siem_app. Không có nội dung tệp, không địa chỉ nào trong log. Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.geoip_status (
    instance text        NOT NULL CHECK (instance <> ''),
    db       text        NOT NULL CHECK (db IN ('city', 'asn')),
    path     text        NOT NULL CHECK (octet_length(path) <= 1024),
    -- problem: tệp trên đĩa không được dùng vì sao; rỗng là đang dùng đúng tệp trên đĩa.
    problem  text        NOT NULL DEFAULT '' CHECK (problem IN ('', 'missing', 'broken', 'shrunk')),
    since    timestamptz,
    -- built: giờ dựng của bản đang dùng trong RAM; NULL khi chưa dùng bản nào.
    built    timestamptz,
    seen_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (instance, db)
);
GRANT SELECT, INSERT, DELETE ON siem.geoip_status TO siem_app;
GRANT UPDATE (path, problem, since, built, seen_at) ON siem.geoip_status TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.geoip_status;
