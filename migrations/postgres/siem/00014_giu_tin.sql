-- Xoá một kênh không được cuốn theo tin nó còn nợ (LLD 06 mục 4). Mọi lệnh chạy lại được.

-- +goose Up
-- Không có ON DELETE: còn tin thì PostgreSQL từ chối xoá kênh. Muốn thôi dùng thì tắt nó, và lúc đó tin được giao cho kênh khác.
ALTER TABLE siem.outbox DROP CONSTRAINT IF EXISTS outbox_channel_id_fkey;
ALTER TABLE siem.outbox ADD CONSTRAINT outbox_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES siem.notify_channels;

-- +goose Down
ALTER TABLE siem.outbox DROP CONSTRAINT IF EXISTS outbox_channel_id_fkey;
ALTER TABLE siem.outbox ADD CONSTRAINT outbox_channel_id_fkey FOREIGN KEY (channel_id) REFERENCES siem.notify_channels ON DELETE CASCADE;
