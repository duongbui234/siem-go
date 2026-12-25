-- Nguồn im lặng (LLD 06 mục 3.6). Mọi lệnh chạy lại được.

-- +goose Up
-- NULL là không canh. Có sàn vì jobs hỏi kho mỗi phút: ngưỡng ngắn hơn hai nhịp thì nhịp nào trễ cũng thành sự cố.
ALTER TABLE siem.sources ADD COLUMN IF NOT EXISTS silent_after interval DEFAULT '8 minutes'
    CONSTRAINT sources_silent_after_check CHECK (silent_after >= interval '2 minutes');
-- Sự kiện thử có ngân sách lỗi của riêng nó.
UPDATE siem.sources SET silent_after = NULL WHERE source_id = 'smoke';

-- Giờ nhận của log mới nhất đã vào kho, cho mỗi nguồn từng gửi.
CREATE TABLE IF NOT EXISTS siem.source_seen (
    source_id text        PRIMARY KEY REFERENCES siem.sources,
    last_at   timestamptz NOT NULL
);
-- Quãng im dài nhất của từng ngày, giữ bảy ngày: để gợi ý ngưỡng ở `siemctl source health`.
CREATE TABLE IF NOT EXISTS siem.source_gaps (
    source_id text     NOT NULL REFERENCES siem.sources,
    day       date     NOT NULL,             -- UTC
    longest   interval NOT NULL,
    PRIMARY KEY (source_id, day)
);

-- +goose Down
DROP TABLE IF EXISTS siem.source_gaps;
DROP TABLE IF EXISTS siem.source_seen;
ALTER TABLE siem.sources DROP COLUMN IF EXISTS silent_after;
