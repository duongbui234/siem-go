-- "Lần đầu thấy" (ADR-0061, LLD 14 mục 3.1 tới 3.3): bảng nói một tên miền, IP đích, băm tệp hay cặp người và IP
-- được thấy sớm nhất và muộn nhất lúc nào, và cột băm tệp của sự kiện để gom được loại băm tệp. Việc first-seen của
-- jobs gom mỗi phút từ events theo giờ VÀO KHO; không có materialized view nào trên đường ghi (ADR-0061).
--
-- Chạy `siemctl migrate up` TRƯỚC khi chạy event-sink mới: thiếu cột thì INSERT bị từ chối và event-sink dừng. Part cũ
-- không bị ghi lại, dòng cũ đọc ra rỗng. Mọi lệnh chạy lại được.
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `file_sha256` String DEFAULT '' CODEC(ZSTD(1));

-- kind: domain, dst_ip, file_hash, user_ip, và _since, _gap là các mốc của việc gom (LLD 14 mục 3.1). key: giá trị,
-- cắt ở 512 byte. first_seen, last_seen là giờ NHẬN, không bao giờ là giờ do người gửi log viết.
--
-- AggregatingMergeTree gộp hai dòng cùng (kind, key) thành một dòng giữ min(first_seen) và max(last_seen): gom lại một
-- lát đã gom không đổi số (INV-08). Phần chưa gộp còn hai dòng, nên câu đọc luôn min/max theo khoá.
--
-- Gộp chỉ trong cùng phân vùng: một khoá còn thấy qua giao thừa có hai dòng ở hai năm, đọc ra vẫn đúng. Phân vùng theo
-- năm của last_seen để dòng không thấy lại hơn hai năm rơi cả phân vùng (ttl_only_drop_parts).
CREATE TABLE IF NOT EXISTS ${db}.first_seen
(
    `kind`       LowCardinality(String),
    `key`        String,
    `first_seen` SimpleAggregateFunction(min, DateTime64(3, 'UTC')),
    `last_seen`  SimpleAggregateFunction(max, DateTime64(3, 'UTC'))
)
ENGINE = ReplicatedAggregatingMergeTree('/clickhouse/tables/{shard}/${db}/first_seen', '{replica}')
PARTITION BY toYear(last_seen)
ORDER BY (kind, key)
TTL toStartOfYear(last_seen) + INTERVAL 2 YEAR
SETTINGS storage_policy = 'siem_hot',
         ttl_only_drop_parts = 1,
         fsync_after_insert = 1,
         fsync_part_directory = 1,
         min_rows_to_fsync_after_merge = 1;

-- Việc gom chạy bằng siem_lookup_writer của jobs: đọc ĐÚNG tám cột của events, không đọc được dòng log gốc, dòng lệnh
-- hay URL (T-89, T-91). Nhờ vậy lộ mật khẩu này không lộ log.
GRANT SELECT(source_id, received_at, ingest_time, user_name, src_ip, dst_ip, dns_query, file_sha256) ON ${db}.events TO siem_lookup_writer;
GRANT SELECT, INSERT ON ${db}.first_seen TO siem_lookup_writer;
-- Câu tìm của người dùng tra bảng này bằng lệnh lookup first_seen_*. siem_reader (câu luật) đã đọc được mọi bảng.
GRANT SELECT ON ${db}.first_seen TO siem_search;
