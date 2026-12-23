-- Bảng sự kiện duy nhất (LLD 02 mục 4.1, ADR-0036). ${db} là database đích: siem ở lab và sản
-- phẩm, tên ngẫu nhiên trong test integration. Mọi lệnh có IF NOT EXISTS: ClickHouse không có giao
-- dịch DDL, chạy lại sau khi hỏng giữa chừng phải qua.
--
-- Ba cột vị trí trên Kafka (topic_id, partition, offset) thêm ở ticket 16.

CREATE DATABASE IF NOT EXISTS ${db};

-- ReplicatedMergeTree ngay cả với một bản sao (ADR-0037). Đường dẫn Keeper chứa tên database, nên
-- mỗi database của test có chỗ riêng.
--
-- ORDER BY không có bản cài hay tổ chức: mỗi bản cài một tổ chức, một database. time đứng cuối để
-- đọc theo khoảng thời gian trong một nhóm (giờ, lớp sự kiện, nguồn) chỉ chạm đúng granule của nó.
--
-- PARTITION BY ngày NHẬN, không phải ngày sự kiện: thời gian trong log do người gửi viết, một log
-- ghi giờ sai không được tạo phân vùng rải khắp lịch. Lớp thời hạn đứng trước để hết hạn là xoá cả
-- phân vùng (ttl_only_drop_parts).
--
-- Ba cấu hình fsync: dữ liệu đã trả lời là đã xuống đĩa, cả lúc ghi lẫn lúc gộp. Cái mất: chậm hơn,
-- và giá đó trả một lần cho mỗi khối 50.000 dòng.
CREATE TABLE IF NOT EXISTS ${db}.events
(
    event_id         FixedString(16),
    source_id        LowCardinality(String),
    source_auth      LowCardinality(String),                 -- token | mtls | address
    time             DateTime64(3, 'UTC'),
    received_at      DateTime64(3, 'UTC'),
    ingest_time      DateTime64(3, 'UTC') DEFAULT now64(3, 'UTC'),
    class_uid        UInt32,
    category_uid     UInt16,
    activity_id      UInt16,
    type_uid         UInt64,
    severity_id      UInt8,
    status_id        UInt8,
    ocsf_version     LowCardinality(String),
    parser           LowCardinality(String),
    parser_version   LowCardinality(String),
    storage_class    UInt8,                                  -- lớp thời hạn, 0 đến 7
    expires_at       DateTime('UTC'),
    user_name        String,
    src_ip           IPv6,
    src_port         UInt16,
    dst_ip           IPv6,
    dst_port         UInt16,
    device_hostname  String,
    process_name     String,
    process_cmd_line String CODEC(ZSTD(3)),
    http_url         String CODEC(ZSTD(3)),
    http_status      UInt16,
    dns_query        String,
    src_country      LowCardinality(String),
    time_suspect     UInt8,
    parse_error      LowCardinality(String),
    raw_data         String CODEC(ZSTD(3)),
    ocsf_json        String CODEC(ZSTD(3)),
    unmapped_json    String CODEC(ZSTD(3)),

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host device_hostname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_raw lower(raw_data) TYPE text(tokenizer = 'splitByNonAlpha')
)
ENGINE = ReplicatedMergeTree('/clickhouse/tables/{shard}/${db}/events', '{replica}')
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (toStartOfHour(time), class_uid, source_id, time)
TTL expires_at DELETE
SETTINGS storage_policy = 'siem_hot',
         ttl_only_drop_parts = 1,
         fsync_after_insert = 1,
         fsync_part_directory = 1,
         min_rows_to_fsync_after_merge = 1,
         -- Cửa sổ nhớ token khối ghi: khối gửi lại trong 50.000 khối và 4 giờ không thành dòng trùng.
         replicated_deduplication_window = 50000,
         replicated_deduplication_window_seconds = 14400;
