-- Luật "ít hơn N" (LLD 09 mục 3.3 và 4): log tới muộn làm thực thể hết thoả điều kiện thì cảnh báo giữ nguyên và ghi thêm
-- số sự kiện mà cửa sổ đó tính lại ra. Trống là chưa từng, hay đã khớp trở lại. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS recount bigint CHECK (recount > 0);
-- Mỗi lần chạy của luật loại này hỏi cảnh báo của vài cửa sổ; không có index này thì nó quét mọi cảnh báo của luật.
CREATE INDEX IF NOT EXISTS alerts_window_idx ON siem.alerts (rule_id, window_start);
GRANT UPDATE (recount) ON siem.alerts TO siem_app;

-- +goose Down
DROP INDEX IF EXISTS siem.alerts_window_idx;
ALTER TABLE siem.alerts
    DROP COLUMN IF EXISTS recount;
