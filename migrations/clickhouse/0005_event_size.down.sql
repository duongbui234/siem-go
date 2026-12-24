-- Gỡ 0005: mất cờ cắt và cỡ gốc của mọi dòng.
ALTER TABLE ${db}.events
    DROP COLUMN IF EXISTS `original_size`,
    DROP COLUMN IF EXISTS `truncated`;
