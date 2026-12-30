-- Tác giả luật đi theo cảnh báo (ADR-0058, LLD 13 mục 4.1). Luật lấy từ kho SigmaHQ theo giấy phép DRL 1.1, giấy phép đó
-- đòi thông báo sinh ra từ luật mang tên tác giả. Hai cột chép từ khoá author và reference của tệp luật lúc tạo cảnh báo,
-- nên sửa hay gỡ luật về sau không đổi ghi công của cảnh báo đã có. Cảnh báo có từ trước, và luật không khai, để rỗng.
-- Chỉ siem_app chèn dòng (quyền INSERT sẵn có cả bảng); không ai được UPDATE hai cột này. Mọi lệnh chạy lại được.

-- +goose Up
ALTER TABLE siem.alerts
    ADD COLUMN IF NOT EXISTS rule_author    text NOT NULL DEFAULT '' CHECK (char_length(rule_author) <= 200),
    ADD COLUMN IF NOT EXISTS rule_reference text NOT NULL DEFAULT '' CHECK (char_length(rule_reference) <= 500);

-- +goose Down
ALTER TABLE siem.alerts
    DROP COLUMN IF EXISTS rule_reference,
    DROP COLUMN IF EXISTS rule_author;
