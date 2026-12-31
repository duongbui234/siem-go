-- Mốc của việc first-seen (ADR-0061, LLD 14 mục 3.2 và 4.1): gom sự kiện vào siem.first_seen của ClickHouse tới đâu.
-- Bản gốc của "lần đầu thấy" nằm ở ClickHouse; bảng này chỉ giữ chỗ đang đứng, nên mất nó thì việc gom bắt đầu lại và
-- không mất dữ liệu nào.
--
-- started_at: lúc bắt đầu gom. live_mark: mọi sự kiện vào kho trước mốc này đã được gom. backfill_before: gom bù đã
-- xong mọi sự kiện nhận từ mốc này trở về sau (tính lùi từ started_at). Cả ba là giờ của ClickHouse. Luật định kỳ tra
-- lần đầu thấy không xét quá live_mark. Đúng một dòng.
-- Mọi lệnh chạy lại được.

-- +goose Up
CREATE TABLE IF NOT EXISTS siem.seen_state (
    only_row        boolean     PRIMARY KEY DEFAULT true CHECK (only_row),
    started_at      timestamptz NOT NULL,
    live_mark       timestamptz NOT NULL,
    backfill_before timestamptz NOT NULL,
    backfill_done   boolean     NOT NULL DEFAULT false
);
GRANT SELECT, INSERT, UPDATE, DELETE ON siem.seen_state TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.seen_state;
