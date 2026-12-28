-- Nguồn của những sự kiện làm nên một tín hiệu của luật (ADR-0036 mục 5, LLD 09 mục 3.4). Tín hiệu có source_id
-- 'findings'; người bị giới hạn nguồn được xét theo cột này. Mảng rỗng ở mọi sự kiện khác.
--
-- Thêm bằng ALTER để bản cài đang có dữ liệu lên được; part cũ không bị ghi lại, dòng cũ đọc ra mảng rỗng. Chạy
-- `siemctl migrate up` TRƯỚC khi chạy event-sink mới: thiếu cột thì INSERT bị từ chối và event-sink dừng.
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `origin_source_ids` Array(LowCardinality(String)) AFTER source_auth;
