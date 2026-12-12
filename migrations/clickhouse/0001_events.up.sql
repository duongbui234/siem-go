-- Bảng sự kiện, bản một node (LLD 06-1 mục 6.2). ${db} là database đích: siem ở lab và
-- sản phẩm, tên ngẫu nhiên trong test integration (LLD 06-13 mục 4.1). Mọi lệnh có
-- IF NOT EXISTS: ClickHouse không có giao dịch DDL, chạy lại sau khi hỏng giữa chừng phải qua.

CREATE DATABASE IF NOT EXISTS ${db};

-- Event Sink chỉ INSERT vào bảng này, trên shard đích (HLD mục 8.3). Engine Null: không lưu, chỉ kích hoạt MV.
CREATE TABLE IF NOT EXISTS ${db}.events_raw_local
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(16),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC'),
    received_at       DateTime64(3, 'UTC'),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    user_name         String,
    src_ip            IPv6,
    src_port          UInt16,
    dst_ip            IPv6,
    dst_port          UInt16,
    device_hostname   String,
    process_name      String,
    process_cmd_line  String,
    http_url          String,
    http_status       UInt16,
    dns_query         String,
    src_country       LowCardinality(String),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String,
    ocsf_json         String,
    unmapped_json     String
)
ENGINE = Null;

CREATE TABLE IF NOT EXISTS ${db}.events_local
(
    tenant_id         LowCardinality(String),
    source_id         LowCardinality(String),
    event_id          FixedString(16),
    ingest_attempt_id UUID,
    time              DateTime64(3, 'UTC'),
    received_at       DateTime64(3, 'UTC'),
    ingest_time       DateTime64(3, 'UTC'),
    class_uid         UInt32,
    category_uid      UInt16,
    activity_id       UInt16,
    type_uid          UInt64,
    severity_id       UInt8,
    status_id         UInt8,
    ocsf_version      LowCardinality(String),
    parser            LowCardinality(String),
    parser_version    LowCardinality(String),
    storage_class     UInt8,
    cold_at           DateTime('UTC'),
    expires_at        DateTime('UTC'),
    user_name         String,
    src_ip            IPv6,
    src_port          UInt16,
    dst_ip            IPv6,
    dst_port          UInt16,
    device_hostname   String,
    process_name      String,
    process_cmd_line  String CODEC(ZSTD(3)),
    http_url          String CODEC(ZSTD(3)),
    http_status       UInt16,
    dns_query         String,
    src_country       LowCardinality(String),
    ioc_labels        Array(LowCardinality(String)),
    time_suspect      UInt8,
    parse_error       LowCardinality(String),
    raw_data          String CODEC(ZSTD(3)),
    ocsf_json         String CODEC(ZSTD(3)),
    unmapped_json     String CODEC(ZSTD(3)),

    INDEX idx_ingest_time ingest_time TYPE minmax GRANULARITY 1,
    INDEX idx_src_ip src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_user user_name TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_host device_hostname TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_raw lower(raw_data) TYPE text(tokenizer = 'splitByNonAlpha')   -- VM-11
)
ENGINE = MergeTree   -- profile chuẩn: ReplicatedMergeTree('/clickhouse/tables/{shard}/events_local', '{replica}')
PARTITION BY (storage_class, toDate(received_at))
ORDER BY (tenant_id, toStartOfHour(time), class_uid, time)
TTL toDateTime(cold_at) TO VOLUME 'cold',
    expires_at DELETE
SETTINGS storage_policy = 'siem_tiered',
         ttl_only_drop_parts = 1,
         index_granularity = 8192,
         -- Chỉ cho MergeTree ở lab: không có cửa sổ này thì insert_deduplication_token không
         -- có tác dụng. ReplicatedMergeTree dùng replicated_deduplication_window (HLD mục 8.3).
         non_replicated_deduplication_window = 10000;

CREATE MATERIALIZED VIEW IF NOT EXISTS ${db}.mv_events TO ${db}.events_local
AS SELECT
    tenant_id, source_id, event_id, ingest_attempt_id,
    time, received_at, now64(3, 'UTC') AS ingest_time,
    class_uid, category_uid, activity_id, type_uid, severity_id, status_id,
    ocsf_version, parser, parser_version,
    storage_class, cold_at, expires_at,
    user_name, src_ip, src_port, dst_ip, dst_port, device_hostname,
    process_name, process_cmd_line, http_url, http_status, dns_query,
    src_country, ioc_labels, time_suspect, parse_error,
    raw_data, ocsf_json, unmapped_json
FROM ${db}.events_raw_local;

-- Bảng đọc qua mọi shard; Event Search và Detection chỉ đọc bảng này.
CREATE TABLE IF NOT EXISTS ${db}.events AS ${db}.events_local
ENGINE = Distributed(siem, ${db}, events_local, cityHash64(tenant_id, source_id));
