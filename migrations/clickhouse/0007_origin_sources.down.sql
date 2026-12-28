-- Gỡ 0007: tín hiệu mất nguồn gốc, nên người bị giới hạn nguồn không còn thấy chúng.
ALTER TABLE ${db}.events
    DROP COLUMN IF EXISTS `origin_source_ids`;
