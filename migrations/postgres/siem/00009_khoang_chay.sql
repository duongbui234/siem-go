-- Những khoảng siem-go đã chạy (LLD 06 mục 3.2). Chỉ gói internal/lease viết SQL lên bảng này. Mọi lệnh chạy lại được.

-- +goose Up
-- Mỗi dòng một khoảng liền; nghỉ dưới 2 phút thì vẫn là một khoảng. Mỗi lần tắt máy thêm một dòng, nên không cần dọn.
CREATE TABLE IF NOT EXISTS siem.run_spans (
    started_at   timestamptz PRIMARY KEY,
    last_tick_at timestamptz NOT NULL CHECK (last_tick_at >= started_at)
);
REVOKE UPDATE, DELETE ON siem.run_spans FROM siem_app;
GRANT UPDATE (last_tick_at) ON siem.run_spans TO siem_app;

-- +goose Down
DROP TABLE IF EXISTS siem.run_spans;
