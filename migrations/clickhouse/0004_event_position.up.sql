-- Vị trí trên Kafka của bản ghi mà dòng đến từ (LLD 02 mục 4.1, INV-11): mã topic, partition,
-- offset. Từ một dòng chỉ ngược được về đúng một bản ghi, kể cả khi topic cùng tên bị tạo lại, và
-- đối soát đếm được khoảng offset nào đã vào kho. Dòng ghi trước migration này mang mã toàn số 0.
--
-- Thêm bằng ALTER chứ không sửa 0001: bản cài đã chạy 0001 cũng lên được. offset tăng dần trong
-- một part nên Delta rồi ZSTD nén gần hết; idx_offset để tìm theo offset không quét cả bảng.
ALTER TABLE ${db}.events
    ADD COLUMN IF NOT EXISTS `topic_id` UUID AFTER unmapped_json,
    ADD COLUMN IF NOT EXISTS `partition` UInt16 AFTER `topic_id`,
    ADD COLUMN IF NOT EXISTS `offset` UInt64 CODEC(Delta, ZSTD(1)) AFTER `partition`,
    ADD INDEX IF NOT EXISTS idx_offset `offset` TYPE minmax GRANULARITY 1;
