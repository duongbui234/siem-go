-- Thử luật trên log của những ngày trước (LLD 09 mục 3.7 và 4): một câu tìm loại "backtest", params giữ phần việc và câu
-- nhắc. Dòng cũ là câu tìm thường. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.searches
    ADD COLUMN IF NOT EXISTS kind   text NOT NULL DEFAULT 'query' CHECK (kind IN ('query', 'backtest')),
    ADD COLUMN IF NOT EXISTS params jsonb;

-- +goose Down
ALTER TABLE siem.searches
    DROP COLUMN IF EXISTS params,
    DROP COLUMN IF EXISTS kind;
