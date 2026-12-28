-- Giờ sự kiện có bản trùng, cho đường đếm nhanh (LLD 08 mục 3.9 và 4). Việc nền duplicate-scan của jobs đánh dấu; api đọc
-- để biết giờ nào đếm thẳng dòng được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.duplicate_hours (
    hour     timestamptz PRIMARY KEY CHECK (extract(epoch FROM hour) % 3600 = 0),
    found_at timestamptz NOT NULL DEFAULT now()
);

-- Một dòng duy nhất: dòng kho nhận trước mốc này đã được xét. Khôi phục ClickHouse bằng bản sao giữ ingest_time cũ thì xoá
-- dòng này để xét lại từ đầu.
CREATE TABLE IF NOT EXISTS siem.duplicate_scan (
    singleton     boolean     PRIMARY KEY DEFAULT true CHECK (singleton),
    scanned_until timestamptz NOT NULL
);

-- jobs ghi; không tiến trình nào được xoá hay sửa giờ đã đánh dấu, vì bỏ một giờ là đếm thừa mà không ai thấy.
GRANT SELECT, INSERT ON siem.duplicate_hours TO siem_app;
GRANT SELECT, INSERT, UPDATE ON siem.duplicate_scan TO siem_app;
GRANT SELECT ON siem.duplicate_hours, siem.duplicate_scan TO siem_api;

-- +goose Down
DROP TABLE IF EXISTS siem.duplicate_scan;
DROP TABLE IF EXISTS siem.duplicate_hours;
