-- Gỡ 0004: bỏ chỉ mục trước rồi mới bỏ cột nó đọc. Mất vị trí Kafka của mọi dòng.
ALTER TABLE ${db}.events
    DROP INDEX IF EXISTS idx_offset,
    DROP COLUMN IF EXISTS `offset`,
    DROP COLUMN IF EXISTS `partition`,
    DROP COLUMN IF EXISTS `topic_id`;
