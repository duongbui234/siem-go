-- Dòng mẫu đi cùng mỗi bản của parser (LLD 11 mục 3.5, ADR-0032): cổng 6 chạy mẫu của bản đang chạy trên bản mới, và
-- `siemctl parser list` chạy lại được các cổng. Bản ghi trước ticket này không có mẫu. Chạy lại được.

-- +goose Up
ALTER TABLE siem.parser_versions
    ADD COLUMN IF NOT EXISTS samples text NOT NULL DEFAULT '' CHECK (octet_length(samples) <= 262144);

-- +goose Down
ALTER TABLE siem.parser_versions DROP COLUMN IF EXISTS samples;
