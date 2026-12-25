-- Dấu để nhận ra khoá của bản cài (LLD 06 mục 3.7). Mọi lệnh chạy lại được.

-- +goose Up
-- Một câu cố định đã khoá bằng SIEM_INSTALL_KEY. Mở được nó là đúng khoá; không mở được thì dừng ngay, thay vì để tới lúc gửi thông báo đầu tiên mới biết. Bảng này chỉ siemctl ghi được.
ALTER TABLE siem.install ADD COLUMN IF NOT EXISTS key_check bytea;

-- +goose Down
ALTER TABLE siem.install DROP COLUMN IF EXISTS key_check;
