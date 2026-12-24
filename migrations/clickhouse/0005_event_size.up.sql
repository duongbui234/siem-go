-- Dòng gốc có bị cắt không, và dài bao nhiêu byte trước khi cắt (LLD 03 mục 3.9).
--
-- Thêm bằng ALTER để bản cài đang có dữ liệu lên được. Dòng ghi trước migration này đọc ra 0 ở cả
-- hai cột, và original_size = 0 nghĩa là đúng như vậy: chưa ai đo. ADD COLUMN chỉ đổi lược đồ, part
-- cũ không bị ghi lại. Chạy `siemctl migrate up` TRƯỚC khi chạy event-sink mới: thiếu cột thì INSERT
-- bị từ chối và event-sink dừng, offset đứng yên.
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `truncated` UInt8 AFTER unmapped_json,
    ADD COLUMN IF NOT EXISTS `original_size` UInt32 AFTER `truncated`;
