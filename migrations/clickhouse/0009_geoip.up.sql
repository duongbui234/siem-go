-- Vị trí và nhà mạng tra lúc chuẩn hoá (LLD 11d mục 3.1, ADR-0036 mục 4: toạ độ được ghi tại chỗ, không tra lại lúc
-- tìm). src_country đã có từ 0001. Toạ độ thiếu là NULL chứ không phải 0, vì 0,0 là một điểm có thật.
--
-- Thêm bằng ALTER để bản cài đang có dữ liệu lên được; part cũ không bị ghi lại, dòng cũ đọc ra rỗng, 0 hay NULL. Chạy
-- `siemctl migrate up` TRƯỚC khi chạy event-sink mới: thiếu cột thì INSERT bị từ chối và event-sink dừng.
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `src_city` LowCardinality(String) AFTER src_country,
    ADD COLUMN IF NOT EXISTS `src_asn` UInt32 AFTER src_city,
    ADD COLUMN IF NOT EXISTS `src_as_org` LowCardinality(String) AFTER src_asn,
    ADD COLUMN IF NOT EXISTS `src_lat` Nullable(Float32) AFTER src_as_org,
    ADD COLUMN IF NOT EXISTS `src_lon` Nullable(Float32) AFTER src_lat,
    ADD COLUMN IF NOT EXISTS `dst_country` LowCardinality(String) AFTER src_lon,
    ADD COLUMN IF NOT EXISTS `dst_city` LowCardinality(String) AFTER dst_country,
    ADD COLUMN IF NOT EXISTS `dst_asn` UInt32 AFTER dst_city,
    ADD COLUMN IF NOT EXISTS `dst_as_org` LowCardinality(String) AFTER dst_asn,
    ADD COLUMN IF NOT EXISTS `dst_lat` Nullable(Float32) AFTER dst_as_org,
    ADD COLUMN IF NOT EXISTS `dst_lon` Nullable(Float32) AFTER dst_lat,
    ADD COLUMN IF NOT EXISTS `geo_version` LowCardinality(String) AFTER dst_lon;
