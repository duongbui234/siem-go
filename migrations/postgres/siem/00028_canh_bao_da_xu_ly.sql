-- Chuyện mới trên cảnh báo đã có người xử lý (ADR-0047, LLD 09 mục 3.6 và 4): lúc đóng ghi lại danh sách nguồn người
-- đóng đã xem; lúc nhận ghi ai nhận; cảnh báo đã nhận mà thêm nguồn thì quay về "mới" và ghi nguồn nào vừa thêm. Dòng
-- đóng trước đợt này để trống closed_sources và được hiểu là "các nguồn đang có". Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS closed_sources   text[],
    ADD COLUMN IF NOT EXISTS acknowledged_by  text,
    ADD COLUMN IF NOT EXISTS returned_at      timestamptz,
    ADD COLUMN IF NOT EXISTS returned_sources text[];
-- jobs đưa cảnh báo "đã nhận" về "mới" khi nó thêm nguồn; api ghi ai nhận và lúc đóng đã thấy gì. jobs không ghi được
-- hai cột của api: một jobs bị chiếm không đóng khống được "tôi đã xem cả nguồn này" để làm im nó (T-05, T-56).
GRANT UPDATE (returned_at, returned_sources) ON siem.alerts TO siem_app;
GRANT UPDATE (closed_sources, acknowledged_by) ON siem.alerts TO siem_api;

-- +goose Down
ALTER TABLE siem.alerts
    DROP COLUMN IF EXISTS returned_sources,
    DROP COLUMN IF EXISTS returned_at,
    DROP COLUMN IF EXISTS acknowledged_by,
    DROP COLUMN IF EXISTS closed_sources;
